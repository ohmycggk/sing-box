//go:build with_quic

package nowhere

import (
	"context"
	"crypto/tls"
	goerrors "errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/option"
	quicpkg "github.com/sagernet/sing-box/protocol/nowhere/carrier/quic"
	"github.com/sagernet/sing-box/protocol/nowhere/core/morph"
	"github.com/sagernet/sing-box/protocol/nowhere/core/qio"
	"github.com/sagernet/sing-box/protocol/nowhere/core/runtime"
	"github.com/sagernet/sing-box/protocol/nowhere/core/wire"
	"github.com/sagernet/sing-box/protocol/nowhere/internal/quicsettings"
	qtls "github.com/sagernet/sing-quic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// nowhereV3MaxDatagramSize is the conservative upper bound the vendored core
// uses when it splits a UDP payload across QUIC DATAGRAM frames. Pinning it
// below quic-go's smallest path-MTU-derived payload limit avoids rejecting the
// first datagram; a DatagramTooLargeError lowers it further at runtime.
const nowhereV3MaxDatagramSize = 1000

// nowhereV3MaxIncomingStreams bounds the streams the peer may open. quic-go maps
// a negative value to zero, which would forbid the peer from opening any
// stream at all, so the bound stays positive.
const nowhereV3MaxIncomingStreams = (1 << 32) - 1

// qioStream adapts *quic.Stream to the vendored qio.Stream. quic-go's Close
// sends FIN and keeps the receive side open, which is exactly CloseWrite; a
// full Close additionally aborts the receive side, like the reference CLI.
type qioStream struct {
	*quic.Stream
}

func (s *qioStream) CloseWrite() error { return s.Stream.Close() }

func (s *qioStream) Close() error {
	s.CancelRead(0)
	return s.Stream.Close()
}

func (s *qioStream) ID() uint64 { return uint64(s.Stream.StreamID()) }

// qioConn adapts *quic.Conn to the vendored qio.Conn.
type qioConn struct {
	conn *quic.Conn
	// datagrams records whether the peer negotiated QUIC DATAGRAM support.
	// MaxDatagramSize reports zero when it did not, so the vendored core
	// refuses UDP instead of writing datagrams the peer will drop.
	datagrams bool
	// maxData remembers a smaller path payload limit reported by quic-go.
	maxData atomic.Int64
	// releasePreAuth lets a Portal connection's receive window grow past the
	// pre-authentication cap once AuthFrame succeeds.
	releasePreAuth func()
}

var (
	_ qio.Conn    = (*qioConn)(nil)
	_ qio.PreAuth = (*qioConn)(nil)
)

func newQIOConn(conn *quic.Conn) *qioConn {
	return newQIOConnWithPreAuth(conn, nil)
}

func newQIOConnWithPreAuth(conn *quic.Conn, releasePreAuth func()) *qioConn {
	return &qioConn{
		conn:           conn,
		datagrams:      conn.ConnectionState().SupportsDatagrams.Remote,
		releasePreAuth: releasePreAuth,
	}
}

// ReleasePreAuth implements qio.PreAuth.
func (c *qioConn) ReleasePreAuth() {
	if c.releasePreAuth != nil {
		c.releasePreAuth()
	}
}

func (c *qioConn) TLSVersion() uint16 { return c.conn.ConnectionState().TLS.Version }
func (c *qioConn) ALPN() string       { return c.conn.ConnectionState().TLS.NegotiatedProtocol }

func (c *qioConn) Exporter() ([]byte, error) {
	state := c.conn.ConnectionState().TLS
	return (&state).ExportKeyingMaterial(wire.ExporterLabel, []byte{}, wire.ExporterLen)
}

func (c *qioConn) AcceptStream(ctx context.Context) (qio.Stream, error) {
	stream, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &qioStream{Stream: stream}, nil
}

func (c *qioConn) OpenStream(ctx context.Context) (qio.Stream, error) {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &qioStream{Stream: stream}, nil
}

func (c *qioConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.conn.ReceiveDatagram(ctx)
}

// SendDatagram writes one DATAGRAM and remembers a smaller limit the path
// reports. The vendored core asks MaxDatagramSize again for the next packet, so
// the flow converges instead of failing every oversized datagram.
func (c *qioConn) SendDatagram(b []byte) error {
	err := c.conn.SendDatagram(b)
	if err != nil {
		var tooLarge *quic.DatagramTooLargeError
		if goerrors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > 0 {
			c.maxData.Store(tooLarge.MaxDatagramPayloadSize)
		}
	}
	return err
}

func (c *qioConn) MaxDatagramSize() int {
	if !c.datagrams {
		return 0
	}
	if n := c.maxData.Load(); n > 0 && int(n) < nowhereV3MaxDatagramSize {
		return int(n)
	}
	return nowhereV3MaxDatagramSize
}

func (c *qioConn) CloseWithError(code uint64, message string) error {
	return c.conn.CloseWithError(quic.ApplicationErrorCode(code), message)
}

func (c *qioConn) Context() context.Context { return c.conn.Context() }
func (c *qioConn) RemoteAddr() net.Addr     { return c.conn.RemoteAddr() }

// preAuthGate tracks per-connection authentication state for a Portal QUIC
// listener so unauthenticated peers stay capped at the pre-auth window.
type preAuthGate struct {
	mu       sync.RWMutex
	released map[*quic.Conn]struct{}
}

func newPreAuthGate() *preAuthGate {
	return &preAuthGate{released: make(map[*quic.Conn]struct{})}
}

func (g *preAuthGate) allow(conn *quic.Conn, _ uint64) bool {
	g.mu.RLock()
	_, ok := g.released[conn]
	g.mu.RUnlock()
	return ok
}

func (g *preAuthGate) release(conn *quic.Conn) {
	if conn == nil {
		return
	}
	g.mu.Lock()
	// Checking the connection context under g.mu linearizes with forget(conn)
	// scheduled on the same context, so a closed connection never leaves an
	// orphaned entry behind.
	if ctx := conn.Context(); ctx == nil || ctx.Err() == nil {
		g.released[conn] = struct{}{}
	}
	g.mu.Unlock()
}

func (g *preAuthGate) forget(conn *quic.Conn) {
	g.mu.Lock()
	delete(g.released, conn)
	g.mu.Unlock()
}

func (g *preAuthGate) clear() {
	g.mu.Lock()
	for conn := range g.released {
		delete(g.released, conn)
	}
	g.mu.Unlock()
}

// qioListener adapts *quic.Listener to the vendored qio.Listener.
type qioListener struct {
	listener          *quic.Listener
	transport         *quic.Transport
	congestionControl quicsettings.CongestionControl
	gate              *preAuthGate
	stopCtx           func() bool
	closeOnce         sync.Once
	closeErr          error
}

var _ qio.Listener = (*qioListener)(nil)

func newQIOListener(listener *quic.Listener, transport *quic.Transport, congestionControl quicsettings.CongestionControl, gate *preAuthGate) *qioListener {
	return &qioListener{
		listener:          listener,
		transport:         transport,
		congestionControl: congestionControl,
		gate:              gate,
	}
}

func (l *qioListener) Accept(ctx context.Context) (qio.Conn, error) {
	conn, err := l.listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	conn.SetCongestionControl(quicpkg.NewCongestionController(ctx, conn, l.congestionControl))
	var releasePreAuth func()
	if l.gate != nil {
		gate := l.gate
		releasePreAuth = func() { gate.release(conn) }
		context.AfterFunc(conn.Context(), func() { gate.forget(conn) })
	}
	return newQIOConnWithPreAuth(conn, releasePreAuth), nil
}

func (l *qioListener) Close() error {
	l.closeOnce.Do(func() {
		if l.stopCtx != nil {
			l.stopCtx()
		}
		if l.gate != nil {
			l.gate.clear()
		}
		err := l.listener.Close()
		if l.transport != nil {
			if trErr := l.transport.Close(); err == nil {
				err = trErr
			}
		}
		l.closeErr = err
	})
	return l.closeErr
}

// connectedPacketConn presents a connected UDP socket as a net.PacketConn so
// the Nowhere 3 Morph wrapper can seal it below QUIC.
type connectedPacketConn struct {
	net.Conn
	remote net.Addr
}

func (c *connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.remote, err
}

func (c *connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(p)
}

// Write sends on the connected socket. sagernet/quic-go reaches a connected
// packet conn through net.Conn.Write, which would bypass the Morph wrapper's
// WriteTo and skip the Nowhere 3.5 UDP prelude, so a wrapped socket's own Write
// is honored before falling back to the underlying connection.
func (c *connectedPacketConn) Write(p []byte) (int, error) {
	if w, ok := c.Conn.(morph.PacketWriter); ok {
		return w.Write(p)
	}
	return c.Conn.Write(p)
}

// nowhereV3QUICConfig builds the Nowhere 3.5 QUIC transport config: the runtime
// memory profile and idle timeout seed the defaults, then the user's QUIC
// options override them. A Portal listener passes a gate to start every
// connection at the pre-authentication window.
func nowhereV3QUICConfig(quicOptions option.QUICOptions, morphOn bool, gate *preAuthGate) (*quic.Config, error) {
	settings, err := runtime.Load("", false)
	if err != nil {
		return nil, err
	}
	profile := settings.Profile
	if profile.Stream == 0 || profile.Connection == 0 {
		profile = runtime.Profile{Name: "throughput", Stream: 4 << 20, Connection: 32 << 20, Send: 32 << 20}
	}
	config := quicpkg.BuildQUICConfig(quicOptions)
	if quicOptions.StreamReceiveWindow.Value() == 0 {
		config.InitialStreamReceiveWindow = profile.Stream
		config.MaxStreamReceiveWindow = profile.Stream
	}
	if quicOptions.ConnectionReceiveWindow.Value() == 0 {
		connWindow := profile.Connection
		if gate != nil {
			connWindow = runtime.PreAuthConnWindow
		}
		config.InitialConnectionReceiveWindow = connWindow
		config.MaxConnectionReceiveWindow = profile.Connection
	}
	if quicOptions.IdleTimeout.Build() <= 0 {
		if settings.UDPIdleTimeout > 0 {
			config.MaxIdleTimeout = settings.UDPIdleTimeout
		}
	}
	if quicOptions.MaxConcurrentStreams == 0 {
		config.MaxIncomingStreams = nowhereV3MaxIncomingStreams
		config.MaxIncomingUniStreams = nowhereV3MaxIncomingStreams
	}
	if morphOn {
		// Morph seals every datagram with a 12-byte nonce below QUIC. Pin the
		// packet size at the QUIC minimum and skip path-MTU discovery so the
		// UDP payload stays inside a 1212-byte path instead of growing to the
		// link MTU and getting IP-fragmented.
		config.DisablePathMTUDiscovery = true
		config.InitialPacketSize = 1200
	}
	if gate != nil {
		config.AllowConnectionWindowIncrease = gate.allow
	}
	return config, nil
}

// dialNowhereV3QUICCarrier opens the QUIC carrier for the Vector/Egress client.
// Morph seals the packet socket below QUIC on the host side; the TLS config
// already pins TLS 1.3 and ALPN nw3 with session resumption disabled.
func dialNowhereV3QUICCarrier(ctx context.Context, dialer N.Dialer, destination M.Socksaddr, tlsConfig *tls.Config, quicOptions option.QUICOptions, congestionControl quicsettings.CongestionControl, morphKeys *morph.Keys) (qio.Conn, error) {
	conn, err := dialer.DialContext(ctx, "udp", destination)
	if err != nil {
		return nil, err
	}
	qtls.SetDesiredBufferSizes(conn)
	remote := conn.RemoteAddr()
	var packetConn net.PacketConn = &connectedPacketConn{Conn: conn, remote: remote}
	if morphKeys != nil {
		wrapped, wrapErr := morph.WrapPacketConn(packetConn, *morphKeys, true)
		if wrapErr != nil {
			_ = conn.Close()
			return nil, wrapErr
		}
		packetConn = wrapped
	}
	quicConfig, err := nowhereV3QUICConfig(quicOptions, morphKeys != nil, nil)
	if err != nil {
		_ = packetConn.Close()
		return nil, err
	}
	qconn, err := quic.Dial(ctx, packetConn, remote, tlsConfig, quicConfig)
	if err != nil {
		_ = packetConn.Close()
		return nil, err
	}
	context.AfterFunc(qconn.Context(), func() {
		_ = packetConn.Close()
	})
	qconn.SetCongestionControl(quicpkg.NewCongestionController(ctx, qconn, congestionControl))
	return newQIOConn(qconn), nil
}

// dialNowhereV3TLSCarrier opens the raw TLS-over-TCP carrier towards a Portal.
// The vendored Vector/Egress derives the Morph keys, wraps the socket below TLS
// and performs the TLS 1.3 handshake itself, so this dialer only opens TCP.
func dialNowhereV3TLSCarrier(ctx context.Context, dialer N.Dialer, destination M.Socksaddr) (net.Conn, error) {
	return dialer.DialContext(ctx, "tcp", destination)
}

// listenNowhereV3QUIC starts the non-Early QUIC listener for the Portal.
func listenNowhereV3QUIC(ctx context.Context, packetConn net.PacketConn, tlsConfig *tls.Config, quicOptions option.QUICOptions, congestionControl quicsettings.CongestionControl, morphOn bool) (qio.Listener, error) {
	gate := newPreAuthGate()
	quicConfig, err := nowhereV3QUICConfig(quicOptions, morphOn, gate)
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{
		Conn:                packetConn,
		VerifySourceAddress: func(net.Addr) bool { return true },
	}
	listener, err := transport.Listen(tlsConfig, quicConfig)
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	ql := newQIOListener(listener, transport, congestionControl, gate)
	ready := make(chan struct{})
	ql.stopCtx = context.AfterFunc(ctx, func() {
		<-ready
		_ = ql.Close()
	})
	close(ready)
	return ql, nil
}
