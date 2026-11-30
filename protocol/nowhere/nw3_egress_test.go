package nowhere

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// TestNowhereV3TLSEgressForwarding runs a Portal in egress mode over the TCP
// carrier (Nowhere 3.3): the Vector dials the Portal, the Portal claims one TLS
// Egress registration per flow, and the Egress client serves the flow through
// the router. Since 3.3 a TLS registration carries exactly one flow, so the TCP
// and UDP flows each take their own registration.
func TestNowhereV3TLSEgressForwarding(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().Logger()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	echo := startChainTestEcho(t)
	router := &nw3TestRouter{target: echo}
	listenPort := chainTestFreePort(t)
	morphOff := false

	server, err := NewInbound(context.Background(), router, logger, "nw3-portal", option.NowhereInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: listenPort,
		},
		Password: testNw3Key,
		Net:      nowhereV3NetTCP,
		Egress:   true,
		Morph:    &morphOff,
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

	exit, err := NewEgressInbound(context.Background(), router, logger, "nw3-egress", option.NowhereEgressInboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: listenPort},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         &morphOff,
		Insecure:      true,
	})
	require.NoError(t, err)
	exitInbound := exit.(*EgressInbound)
	require.NoError(t, exitInbound.Start(adapter.StartStateStart, nil))
	t.Cleanup(func() { _ = exitInbound.Close() })

	client, err := NewOutbound(context.Background(), router, logger, "nw3-client", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: listenPort},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         &morphOff,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.NoError(t, err)
	clientOutbound := client.(*OutboundV3)
	t.Cleanup(func() { _ = clientOutbound.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var conn net.Conn
	require.Eventually(t, func() bool {
		dialed, dialErr := client.DialContext(ctx, N.NetworkTCP, echo)
		if dialErr != nil {
			return false
		}
		conn = dialed
		return true
	}, 10*time.Second, 100*time.Millisecond)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	payload := []byte("nw3-tls-egress")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	reply := make([]byte, len(payload))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, payload, reply)
	require.NoError(t, conn.Close())

	require.Equal(t, int64(1), router.tcpFlows.Load())
}

// TestNowhereV3TLSEgressMorphAESCoreForwarding verifies TLS Egress with Nowhere
// 3.5 Morph enabled using AES-128-CTR and Core grade.
func TestNowhereV3TLSEgressMorphAESCoreForwarding(t *testing.T) {
	t.Parallel()
	logger := log.NewNOPFactory().Logger()
	_, certPEM, keyPEM := chainTestKeyPair(t)
	echo := startChainTestEcho(t)
	router := &nw3TestRouter{target: echo}
	listenPort := chainTestFreePort(t)
	morphOn := true

	server, err := NewInbound(context.Background(), router, logger, "nw3-portal-aes-core", option.NowhereInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
			ListenPort: listenPort,
		},
		Password: testNw3Key,
		Net:      nowhereV3NetTCP,
		Egress:   true,
		Morph:    &morphOn,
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

	exit, err := NewEgressInbound(context.Background(), router, logger, "nw3-egress-aes-core", option.NowhereEgressInboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: listenPort},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         &morphOn,
		Cipher:        "aes",
		Grade:         "core",
		Insecure:      true,
	})
	require.NoError(t, err)
	exitInbound := exit.(*EgressInbound)
	require.NoError(t, exitInbound.Start(adapter.StartStateStart, nil))
	t.Cleanup(func() { _ = exitInbound.Close() })

	client, err := NewOutbound(context.Background(), router, logger, "nw3-client-aes-core", option.NowhereOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: listenPort},
		Password:      testNw3Key,
		Net:           nowhereV3NetTCP,
		Morph:         &morphOn,
		Cipher:        "aes",
		Grade:         "core",
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{Enabled: true, Insecure: true},
		},
	})
	require.NoError(t, err)
	clientOutbound := client.(*OutboundV3)
	t.Cleanup(func() { _ = clientOutbound.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var conn net.Conn
	require.Eventually(t, func() bool {
		dialed, dialErr := client.DialContext(ctx, N.NetworkTCP, echo)
		if dialErr != nil {
			return false
		}
		conn = dialed
		return true
	}, 10*time.Second, 100*time.Millisecond)
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	payload := []byte("nw3-tls-egress-aes-core")
	_, err = conn.Write(payload)
	require.NoError(t, err)
	reply := make([]byte, len(payload))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, payload, reply)
	require.NoError(t, conn.Close())

	require.Equal(t, int64(1), router.tcpFlows.Load())
}
