package nowhere

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/nowhere/core/morph"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// testNw3Key is a Nowhere 3 service key: exactly 32 lowercase hex characters.
// The nw2 keys in chain_test.go are deliberately not reused here: the two
// stacks have different key rules and must not be mixed.
const testNw3Key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"

func TestResolveNowhereStack(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		alpn  []string
		stack nowhereStack
	}{
		{nil, nowhereStackNw3},
		{[]string{""}, nowhereStackNw3},
		{[]string{"nw3"}, nowhereStackNw3},
		{[]string{"nw2"}, nowhereStackNw2},
		{[]string{"custom/1"}, nowhereStackNw2},
	} {
		stack, err := resolveNowhereStack(badoption.Listable[string](testCase.alpn))
		require.NoError(t, err)
		require.Equal(t, testCase.stack, stack)
	}
	_, err := resolveNowhereStack(badoption.Listable[string]{"nw2", "nw3"})
	require.ErrorContains(t, err, "exactly one ALPN")
}

func TestResolveNowhereMorph(t *testing.T) {
	t.Parallel()
	require.False(t, resolveNowhereMorph(nil, nowhereStackNw2))
	require.True(t, resolveNowhereMorph(nil, nowhereStackNw3))
	require.True(t, resolveNowhereMorph(common.Ptr(true), nowhereStackNw2))
	require.False(t, resolveNowhereMorph(common.Ptr(false), nowhereStackNw3))
}

func TestNowhereV3Net(t *testing.T) {
	t.Parallel()
	for _, testCase := range []struct {
		raw string
		net string
	}{
		{"", nowhereV3NetTCP},
		{"tcp", nowhereV3NetTCP},
		{"udp", nowhereV3NetUDP},
	} {
		net, err := nowhereV3Net(testCase.raw)
		require.NoError(t, err)
		require.Equal(t, testCase.net, net)
	}
	_, err := nowhereV3Net("quic")
	require.ErrorContains(t, err, "net must be tcp or udp")
}

func TestNowhereV3MorphCipherAndGrade(t *testing.T) {
	t.Parallel()
	cipher, err := nowhereV3MorphCipher("")
	require.NoError(t, err)
	require.Equal(t, morph.CipherChaCha, cipher)
	cipher, err = nowhereV3MorphCipher("aes")
	require.NoError(t, err)
	require.Equal(t, morph.CipherAES, cipher)
	_, err = nowhereV3MorphCipher("AES")
	require.Error(t, err)

	grade, err := nowhereV3MorphGrade("")
	require.NoError(t, err)
	require.Equal(t, morph.GradeFull, grade)
	grade, err = nowhereV3MorphGrade("core")
	require.NoError(t, err)
	require.Equal(t, morph.GradeCore, grade)
	_, err = nowhereV3MorphGrade("Full")
	require.Error(t, err)

	// The long-term key schedule does not depend on the cipher or grade; both
	// travel beside it as fields, and an unknown value must be rejected.
	aesCore, err := nowhereV3MorphKeys(testNw3Key, morph.CipherAES, morph.GradeCore, true)
	require.NoError(t, err)
	require.Equal(t, morph.CipherAES, aesCore.Cipher)
	require.Equal(t, morph.GradeCore, aesCore.Grade)
	chachaFull, err := nowhereV3MorphKeys(testNw3Key, morph.CipherChaCha, morph.GradeFull, true)
	require.NoError(t, err)
	require.Equal(t, chachaFull.UDPC2S, aesCore.UDPC2S)
	require.Equal(t, morph.CipherChaCha, chachaFull.Cipher)
	require.Equal(t, morph.GradeFull, chachaFull.Grade)
	disabled, err := nowhereV3MorphKeys(testNw3Key, morph.CipherChaCha, morph.GradeFull, false)
	require.NoError(t, err)
	require.Nil(t, disabled)
}

func TestValidateNowhereNw2RejectsNowhere3Fields(t *testing.T) {
	t.Parallel()
	require.ErrorContains(t, validateNowhereNw2OutboundOptions(&option.NowhereOutboundOptions{
		Net: "tcp",
	}), "net is a Nowhere 3 field")
	require.NoError(t, validateNowhereNw2OutboundOptions(&option.NowhereOutboundOptions{}))
	require.ErrorContains(t, validateNowhereNw2InboundOptions(&option.NowhereInboundOptions{
		Net: "udp",
	}), "net is a Nowhere 3 field")
	require.ErrorContains(t, validateNowhereNw2InboundOptions(&option.NowhereInboundOptions{
		Egress: true,
	}), "egress is a Nowhere 3 field")
	require.ErrorContains(t, validateNowhereNw2InboundOptions(&option.NowhereInboundOptions{
		Cipher: "aes",
	}), "cipher is a Nowhere 3 field")
	require.ErrorContains(t, validateNowhereNw2InboundOptions(&option.NowhereInboundOptions{
		Grade: "core",
	}), "grade is a Nowhere 3 field")
	require.ErrorContains(t, validateNowhereNw2OutboundOptions(&option.NowhereOutboundOptions{
		Cipher: "aes",
	}), "cipher is a Nowhere 3 field")
	require.ErrorContains(t, validateNowhereNw2OutboundOptions(&option.NowhereOutboundOptions{
		Grade: "core",
	}), "grade is a Nowhere 3 field")
	require.NoError(t, validateNowhereNw2InboundOptions(&option.NowhereInboundOptions{}))
}

func TestNw3TargetFromSocksaddr(t *testing.T) {
	t.Parallel()
	domainTarget, err := nw3TargetFromSocksaddr(M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	require.False(t, domainTarget.IsIP())
	require.Equal(t, "example.com", domainTarget.Host)
	require.Equal(t, uint16(443), domainTarget.Port)
	require.Equal(t, "example.com:443", domainTarget.HostPort())

	ipTarget, err := nw3TargetFromSocksaddr(M.ParseSocksaddr("127.0.0.1:8080"))
	require.NoError(t, err)
	require.True(t, ipTarget.IsIP())
	require.Equal(t, netip.MustParseAddr("127.0.0.1"), ipTarget.Addr)
	require.Equal(t, uint16(8080), ipTarget.Port)
}

func TestNowhereV3ValidatesCipherAndGradeWhenMorphDisabled(t *testing.T) {
	t.Parallel()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	morphOff := false

	_, err := NewInbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3-in", option.NowhereInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: chainTestFreePort(t),
		},
		Password: testNw3Key,
		Morph:    &morphOff,
		Cipher:   "invalid",
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:     true,
				Certificate: badoption.Listable[string]{string(certPEM)},
				Key:         badoption.Listable[string]{string(keyPEM)},
			},
		},
	})
	require.Error(t, err)

	_, err = NewOutbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3-out", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 2080},
		Password:      testNw3Key,
		Morph:         &morphOff,
		Grade:         "invalid",
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.Error(t, err)

	_, err = NewEgressInbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3-egress", option.NowhereEgressInboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 2080},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         &morphOff,
		Grade:         "invalid",
		Insecure:      true,
	})
	require.Error(t, err)
}

func TestNowhereV3CarrierScopedPreludeEnvValidation(t *testing.T) {
	t.Setenv("NOW_MORPH_TCP_PRELUDE", "bogus")
	t.Setenv("NOW_MORPH_UDP_PRELUDE", "fade")

	_, err := NewOutbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3-tcp-out", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 2080},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         common.Ptr(true),
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.Error(t, err)

	_, err = NewEgressInbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3-tcp-egress", option.NowhereEgressInboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 2080},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         common.Ptr(true),
		Insecure:      true,
	})
	require.Error(t, err)

	// When morph is disabled, invalid TCP prelude env is ignored.
	outOff, err := NewOutbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3-tcp-off", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 2080},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         common.Ptr(false),
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.NoError(t, err)
	require.NoError(t, outOff.(*OutboundV3).Close())
}

func TestPacketPipeCloseDrainsAndRejectsWrites(t *testing.T) {
	t.Parallel()
	dest := M.ParseSocksaddr("127.0.0.1:5353")
	p := newPacketPipe(dest)
	c := p.netConn()
	_, err := c.Write([]byte("ping"))
	require.NoError(t, err)
	rb := buf.NewSize(16)
	defer rb.Release()
	gotDest, err := p.ReadPacket(rb)
	require.NoError(t, err)
	require.Equal(t, dest, gotDest)
	require.Equal(t, "ping", string(rb.Bytes()))

	_, err = c.Write([]byte("queued-up"))
	require.NoError(t, err)
	b := buf.NewSize(16)
	_, err = b.Write([]byte("queued-down"))
	require.NoError(t, err)
	require.NoError(t, p.WritePacket(b, M.Socksaddr{}))
	require.Equal(t, 1, len(p.in))
	require.Equal(t, 1, len(p.out))

	require.NoError(t, p.Close())
	require.Equal(t, 0, len(p.in))
	require.Equal(t, 0, len(p.out))

	_, err = c.Write([]byte("after-close"))
	require.ErrorIs(t, err, net.ErrClosed)
	b2 := buf.NewSize(16)
	_, err = b2.Write([]byte("after-close"))
	require.NoError(t, err)
	require.ErrorIs(t, p.WritePacket(b2, M.Socksaddr{}), net.ErrClosed)
}

func TestValidateNowhereV3InboundOptions(t *testing.T) {
	t.Parallel()
	require.NoError(t, validateNowhereV3InboundOptions(&option.NowhereInboundOptions{}))
	require.ErrorContains(t, validateNowhereV3InboundOptions(&option.NowhereInboundOptions{
		Next: &option.NowhereNextOptions{},
	}), "does not support next chaining")
	require.ErrorContains(t, validateNowhereV3InboundOptions(&option.NowhereInboundOptions{
		MaxUnauthenticatedConnections: common.Ptr(1),
	}), "admission limits are fixed")
	require.ErrorContains(t, validateNowhereV3InboundOptions(&option.NowhereInboundOptions{
		MaxUnauthenticatedPerSource: common.Ptr(1),
	}), "admission limits are fixed")
}

func TestValidateNowhereV3InboundNetworks(t *testing.T) {
	t.Parallel()
	require.NoError(t, validateNowhereV3InboundNetworks(&option.NowhereInboundOptions{}, nowhereV3NetTCP))
	require.NoError(t, validateNowhereV3InboundNetworks(&option.NowhereInboundOptions{
		Network: option.NetworkList(N.NetworkTCP),
	}, nowhereV3NetTCP))
	require.NoError(t, validateNowhereV3InboundNetworks(&option.NowhereInboundOptions{
		Network: option.NetworkList(N.NetworkUDP),
	}, nowhereV3NetUDP))
	require.ErrorContains(t, validateNowhereV3InboundNetworks(&option.NowhereInboundOptions{
		Network: option.NetworkList(N.NetworkUDP),
	}, nowhereV3NetTCP), "implies network tcp")
	require.ErrorContains(t, validateNowhereV3InboundNetworks(&option.NowhereInboundOptions{
		Network: option.NetworkList(N.NetworkTCP),
	}, nowhereV3NetUDP), "implies network udp")
	require.ErrorContains(t, validateNowhereV3InboundNetworks(&option.NowhereInboundOptions{
		Network: option.NetworkList("tcp,udp"),
	}, nowhereV3NetTCP), "implies network tcp")
}

func TestValidateNowhereV3OutboundOptions(t *testing.T) {
	t.Parallel()
	require.NoError(t, validateNowhereV3OutboundOptions(&option.NowhereOutboundOptions{}))
	for name, options := range map[string]*option.NowhereOutboundOptions{
		"up":               {Up: "tcp"},
		"down":             {Down: "tcp"},
		"mux":              {Mux: common.Ptr(1)},
		"pool":             {Pool: common.Ptr(0)},
		"prewarm_on_start": {PrewarmOnStart: true},
		"max_concurrent":   {MaxConcurrentDials: common.Ptr(1)},
		"warm_backoff":     {WarmBackoffInitial: badoption.Duration(time.Second)},
		"warm_backoff_max": {WarmBackoffMax: badoption.Duration(time.Second)},
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, validateNowhereV3OutboundOptions(options))
		})
	}
}

func TestNewInboundV3RejectsUnsupportedFields(t *testing.T) {
	t.Parallel()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	tlsContainer := option.InboundTLSOptionsContainer{
		TLS: &option.InboundTLSOptions{
			Enabled:     true,
			Certificate: badoption.Listable[string]{string(certPEM)},
			Key:         badoption.Listable[string]{string(keyPEM)},
		},
	}
	base := func() option.NowhereInboundOptions {
		return option.NowhereInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: chainTestFreePort(t),
			},
			Password:                   testNw3Key,
			InboundTLSOptionsContainer: tlsContainer,
		}
	}
	for name, mutate := range map[string]func(*option.NowhereInboundOptions){
		"net":         func(o *option.NowhereInboundOptions) { o.Net = "ws" },
		"key":         func(o *option.NowhereInboundOptions) { o.Password = "xyz" },
		"key-length":  func(o *option.NowhereInboundOptions) { o.Password = "0123456789abcdef0123456789abcdef01234567" },
		"next":        func(o *option.NowhereInboundOptions) { o.Next = &option.NowhereNextOptions{} },
		"max-unauth":  func(o *option.NowhereInboundOptions) { o.MaxUnauthenticatedConnections = common.Ptr(1) },
		"network":     func(o *option.NowhereInboundOptions) { o.Network = option.NetworkList(N.NetworkUDP) },
		"cipher":      func(o *option.NowhereInboundOptions) { o.Cipher = "AES" },
		"grade":       func(o *option.NowhereInboundOptions) { o.Grade = "full-mask" },
		"tls-version": func(o *option.NowhereInboundOptions) { o.TLS.MinVersion = "1.2" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := base()
			mutate(&options)
			_, err := NewInbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3", options)
			require.Error(t, err)
		})
	}
}

func TestNewOutboundV3RejectsUnsupportedFields(t *testing.T) {
	t.Parallel()
	base := func() option.NowhereOutboundOptions {
		return option.NowhereOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 2080},
			Password:      testNw3Key,
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
			},
		}
	}
	for name, mutate := range map[string]func(*option.NowhereOutboundOptions){
		"net":            func(o *option.NowhereOutboundOptions) { o.Net = "ws" },
		"password":       func(o *option.NowhereOutboundOptions) { o.Password = "" },
		"key":            func(o *option.NowhereOutboundOptions) { o.Password = "xyz" },
		"key-length":     func(o *option.NowhereOutboundOptions) { o.Password = "0123456789abcdef0123456789abcdef01234567" },
		"up":             func(o *option.NowhereOutboundOptions) { o.Up = "tcp" },
		"down":           func(o *option.NowhereOutboundOptions) { o.Down = "tcp" },
		"mux":            func(o *option.NowhereOutboundOptions) { o.Mux = common.Ptr(1) },
		"pool":           func(o *option.NowhereOutboundOptions) { o.Pool = common.Ptr(0) },
		"prewarm":        func(o *option.NowhereOutboundOptions) { o.PrewarmOnStart = true },
		"max-concurrent": func(o *option.NowhereOutboundOptions) { o.MaxConcurrentDials = common.Ptr(1) },
		"warm-backoff":   func(o *option.NowhereOutboundOptions) { o.WarmBackoffInitial = badoption.Duration(time.Second) },
		"cipher":         func(o *option.NowhereOutboundOptions) { o.Cipher = "AES" },
		"grade":          func(o *option.NowhereOutboundOptions) { o.Grade = "full-mask" },
		"tls-missing":    func(o *option.NowhereOutboundOptions) { o.TLS = nil },
		"tls-reality": func(o *option.NowhereOutboundOptions) {
			o.TLS.Reality = &option.OutboundRealityOptions{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options := base()
			mutate(&options)
			_, err := NewOutbound(context.Background(), &nw3TestRouter{}, log.NewNOPFactory().Logger(), "nw3", options)
			require.Error(t, err)
		})
	}
}

func TestNewOutboundDispatchesStackByALPN(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().Logger()
	legacy := func() option.NowhereOutboundOptions {
		return option.NowhereOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 2080},
			Password:      "secret",
			Up:            "tcp",
			Down:          "tcp",
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true, ALPN: badoption.Listable[string]{"nw2"}},
			},
		}
	}
	out, err := NewOutbound(context.Background(), &nw3TestRouter{}, logger, "nw2", legacy())
	require.NoError(t, err)
	require.IsType(t, &Outbound{}, out)
	require.NoError(t, out.(*Outbound).Close())

	withNet := legacy()
	withNet.Net = "tcp"
	_, err = NewOutbound(context.Background(), &nw3TestRouter{}, logger, "nw2", withNet)
	require.ErrorContains(t, err, "net is a Nowhere 3 field")
}

func TestNewInboundDispatchesStackByALPN(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().Logger()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	legacy := func() option.NowhereInboundOptions {
		return option.NowhereInboundOptions{
			ListenOptions: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				ListenPort: chainTestFreePort(t),
			},
			Password: testPortalKey,
			Network:  option.NetworkList(N.NetworkTCP),
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
				TLS: &option.InboundTLSOptions{
					Enabled:     true,
					ALPN:        badoption.Listable[string]{"nw2"},
					Certificate: badoption.Listable[string]{string(certPEM)},
					Key:         badoption.Listable[string]{string(keyPEM)},
				},
			},
		}
	}
	in, err := NewInbound(context.Background(), &nw3TestRouter{}, logger, "nw2", legacy())
	require.NoError(t, err)
	require.IsType(t, &Inbound{}, in)
	require.NoError(t, in.(*Inbound).Close())

	withEgress := legacy()
	withEgress.Egress = true
	_, err = NewInbound(context.Background(), &nw3TestRouter{}, logger, "nw2", withEgress)
	require.ErrorContains(t, err, "egress is a Nowhere 3 field")

	// An omitted ALPN selects the default Nowhere 3 stack.
	v3 := legacy()
	v3.Password = testNw3Key
	v3.TLS.ALPN = nil
	v3Inbound, err := NewInbound(context.Background(), &nw3TestRouter{}, logger, "nw3", v3)
	require.NoError(t, err)
	require.IsType(t, &InboundV3{}, v3Inbound)
	require.NoError(t, v3Inbound.(*InboundV3).Close())
}

// TestNowhereV3TCPForwarding runs a full Nowhere 3 endpoint pair over the TCP
// transport with Morph on (the v3 default): inbound Portal -> sing-box router ->
// echo target and back, for TCP flows and for UDP flows carried over the TLS
// connection as UoT.
func TestNowhereV3TCPForwarding(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().Logger()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	echo := startChainTestEcho(t)
	router := &nw3TestRouter{target: echo}
	listenPort := chainTestFreePort(t)

	server, err := NewInbound(context.Background(), router, logger, "nw3-server", option.NowhereInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: listenPort,
		},
		Password: testNw3Key,
		Net:      nowhereV3NetTCP,
		Morph:    common.Ptr(true),
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:     true,
				Certificate: badoption.Listable[string]{string(certPEM)},
				Key:         badoption.Listable[string]{string(keyPEM)},
			},
		},
	})
	require.NoError(t, err)
	serverInbound := server.(*InboundV3)
	require.NoError(t, serverInbound.Start(adapter.StartStateStart, nil))
	t.Cleanup(func() { _ = serverInbound.Close() })

	client, err := NewOutbound(context.Background(), router, logger, "nw3-client", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: listenPort},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         common.Ptr(true),
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.NoError(t, err)
	clientOutbound := client.(*OutboundV3)
	t.Cleanup(func() { _ = clientOutbound.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := client.DialContext(ctx, N.NetworkTCP, echo)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	payload := []byte("nw3-tcp")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	reply := make([]byte, len(payload))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, payload, reply)
	require.NoError(t, conn.Close())

	packetConn, err := client.ListenPacket(ctx, echo)
	require.NoError(t, err)
	require.NoError(t, packetConn.SetDeadline(time.Now().Add(5*time.Second)))
	udpPayload := []byte("nw3-udp")
	_, err = packetConn.WriteTo(udpPayload, echo.UDPAddr())
	require.NoError(t, err)
	udpReply := make([]byte, len(udpPayload)+1)
	n, _, err := packetConn.ReadFrom(udpReply)
	require.NoError(t, err)
	require.Equal(t, udpPayload, udpReply[:n])
	_ = packetConn.Close()

	require.Equal(t, int64(1), router.tcpFlows.Load())
	require.Equal(t, int64(1), router.udpFlows.Load())
}

// TestNowhereV3MorphCipherGradeForwarding runs the TCP endpoint pair with the
// Nowhere 3.5 AES cipher and core grade: both ends must derive the same keys
// from the options, so the flow over Morph still round-trips.
func TestNowhereV3MorphCipherGradeForwarding(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().Logger()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	echo := startChainTestEcho(t)
	router := &nw3TestRouter{target: echo}
	listenPort := chainTestFreePort(t)

	server, err := NewInbound(context.Background(), router, logger, "nw3-server", option.NowhereInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: listenPort,
		},
		Password: testNw3Key,
		Net:      nowhereV3NetTCP,
		Morph:    common.Ptr(true),
		Cipher:   "aes",
		Grade:    "core",
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:     true,
				Certificate: badoption.Listable[string]{string(certPEM)},
				Key:         badoption.Listable[string]{string(keyPEM)},
			},
		},
	})
	require.NoError(t, err)
	serverInbound := server.(*InboundV3)
	require.NoError(t, serverInbound.Start(adapter.StartStateStart, nil))
	t.Cleanup(func() { _ = serverInbound.Close() })

	client, err := NewOutbound(context.Background(), router, logger, "nw3-client", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: listenPort},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         common.Ptr(true),
		Cipher:        "aes",
		Grade:         "core",
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.NoError(t, err)
	clientOutbound := client.(*OutboundV3)
	t.Cleanup(func() { _ = clientOutbound.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, echo)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	payload := []byte("nw3-aes-core")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	reply := make([]byte, len(payload))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, payload, reply)
	require.NoError(t, conn.Close())
}

// TestOutboundV3InterfaceUpdatedKeepsDialing guards the v3 outbound against the
// nil-client trap: InterfaceUpdated used to drop the cached client reference,
// and getClient reports a nil one as net.ErrClosed, so the first network event
// after startup killed every later flow. The vendored Vector rebuilds its QUIC
// session on its own after Close, and the TCP transport dials each flow
// through the same client, so the reference has to survive the update.
func TestOutboundV3InterfaceUpdatedKeepsDialing(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().Logger()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	echo := startChainTestEcho(t)
	router := &nw3TestRouter{target: echo}
	listenPort := chainTestFreePort(t)

	server, err := NewInbound(context.Background(), router, logger, "nw3-server", option.NowhereInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: listenPort,
		},
		Password: testNw3Key,
		Net:      nowhereV3NetTCP,
		Morph:    common.Ptr(true),
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:     true,
				Certificate: badoption.Listable[string]{string(certPEM)},
				Key:         badoption.Listable[string]{string(keyPEM)},
			},
		},
	})
	require.NoError(t, err)
	serverInbound := server.(*InboundV3)
	require.NoError(t, serverInbound.Start(adapter.StartStateStart, nil))
	t.Cleanup(func() { _ = serverInbound.Close() })

	client, err := NewOutbound(context.Background(), router, logger, "nw3-client", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: listenPort},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         common.Ptr(true),
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.NoError(t, err)
	clientOutbound := client.(*OutboundV3)
	t.Cleanup(func() { _ = clientOutbound.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	echoRoundTrip := func() error {
		conn, err := client.DialContext(ctx, N.NetworkTCP, echo)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		payload := []byte("nw3-iface")
		if _, err := conn.Write(payload); err != nil {
			return err
		}
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if string(reply) != string(payload) {
			return fmt.Errorf("unexpected echo reply %q", reply)
		}
		return nil
	}

	require.NoError(t, echoRoundTrip())
	clientOutbound.InterfaceUpdated(context.Background())
	require.NoError(t, echoRoundTrip())
}

// nw3TestRouter routes every admitted flow to a fixed echo target, standing in
// for a default direct outbound behind the sing-box router.
type nw3TestRouter struct {
	target   M.Socksaddr
	tcpFlows atomic.Int64
	udpFlows atomic.Int64
}

func (r *nw3TestRouter) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (r *nw3TestRouter) Close() error                                   { return nil }
func (r *nw3TestRouter) PreMatch(adapter.InboundContext, []byte) adapter.PreMatchResult {
	return adapter.PreMatchResult{}
}
func (r *nw3TestRouter) HijackDNSPacket(context.Context, []byte, N.PacketWriter, adapter.InboundContext) {
}
func (r *nw3TestRouter) RouteConnection(context.Context, net.Conn, adapter.InboundContext) error {
	return nil
}
func (r *nw3TestRouter) RoutePacketConnection(context.Context, N.PacketConn, adapter.InboundContext) error {
	return nil
}

func (r *nw3TestRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.tcpFlows.Add(1)
	go func() {
		defer conn.Close()
		upstream, err := net.DialTimeout(N.NetworkTCP, r.target.String(), 5*time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		go func() {
			_, _ = io.Copy(upstream, conn)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(conn, upstream)
	}()
}

func (r *nw3TestRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.udpFlows.Add(1)
	go func() {
		defer conn.Close()
		upstream, err := net.DialUDP(N.NetworkUDP, nil, r.target.UDPAddr())
		if err != nil {
			return
		}
		defer upstream.Close()
		go func() {
			buffer := buf.New()
			defer buffer.Release()
			for {
				buffer.FullReset()
				dest, err := conn.ReadPacket(buffer)
				if err != nil {
					return
				}
				if dest != metadata.Destination {
					return
				}
				if _, err := upstream.Write(buffer.Bytes()); err != nil {
					return
				}
			}
		}()
		reply := make([]byte, 65535)
		for {
			n, err := upstream.Read(reply)
			if err != nil {
				return
			}
			packet := buf.As(reply[:n])
			if err := conn.WritePacket(packet, M.Socksaddr{}); err != nil {
				return
			}
		}
	}()
}

func (r *nw3TestRouter) RuleSet(tag string) (adapter.RuleSet, bool) { return nil, false }
func (r *nw3TestRouter) Rules() []adapter.Rule                      { return nil }
func (r *nw3TestRouter) NeedFindProcess() bool                      { return false }
func (r *nw3TestRouter) NeedFindNeighbor() bool                     { return false }
func (r *nw3TestRouter) NeighborResolver() adapter.NeighborResolver {
	return nil
}
func (r *nw3TestRouter) AppendTracker(adapter.ConnectionTracker) {}
func (r *nw3TestRouter) ResetNetwork()                           {}

var _ adapter.Router = (*nw3TestRouter)(nil)
