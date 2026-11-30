package nowhere

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/nowhere/core/egress"
	"github.com/sagernet/sing-box/protocol/nowhere/core/morph"
	"github.com/sagernet/sing-box/protocol/nowhere/core/qio"
	nwruntime "github.com/sagernet/sing-box/protocol/nowhere/core/runtime"
	"github.com/sagernet/sing-box/protocol/nowhere/core/wire"
	"github.com/sagernet/sing-box/protocol/nowhere/internal/quicsettings"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// nowhereEgressReconnectDelay matches the reference CLI: a dropped
// registration waits three seconds before the host dials the Portal again.
const nowhereEgressReconnectDelay = 3 * time.Second

func RegisterEgressInbound(registry *inbound.Registry) {
	inbound.Register[option.NowhereEgressInboundOptions](registry, C.TypeNowhereEgress, NewEgressInbound)
}

// EgressInbound is the Nowhere 3 Egress client. It never listens: it dials the
// Portal over QUIC or TLS, registers as one of that Portal's exits, and serves
// the flows the Portal opens through the sing-box router. A QUIC registration
// stays claimable and carries many flows; a TLS registration carries exactly
// one flow, so the TLS side keeps a standby pool in step with demand. A Portal
// whose pending set is full answers BUSY, and this inbound keeps retrying
// without preempting the exits already registered.
type EgressInbound struct {
	inbound.Adapter
	ctx              context.Context
	logger           log.ContextLogger
	sharedKey        string
	morph            bool
	morphCipher      morph.Cipher
	morphGrade       morph.Grade
	portalAddr       string
	tlsConfig        *tls.Config
	datagramOverhead int
	dialQUIC         func(ctx context.Context) (qio.Conn, error)
	dialTCP          func(ctx context.Context, addr string) (net.Conn, error)
	upstream         *routerNw3Upstream

	lifecycleMu sync.Mutex
	closed      bool
	runCtx      context.Context
	cancelRun   context.CancelFunc
	done        chan struct{}
}

func NewEgressInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NowhereEgressInboundOptions) (adapter.Inbound, error) {
	if options.Password == "" {
		return nil, E.New("nowhere: missing password")
	}
	if err := wire.ValidateServiceKey(options.Password); err != nil {
		return nil, E.Cause(err, "nowhere: egress key")
	}
	if options.Server == "" || options.ServerPort == 0 {
		return nil, E.New("nowhere: missing server")
	}
	// An omitted net is QUIC, the Nowhere 3 egress default, so existing
	// configurations keep dialing over UDP. nowhereV3Net maps an omitted value
	// to the Portal listener default (tcp), so the egress default is applied
	// before that resolution.
	requestedNet := options.Net
	if requestedNet == "" {
		requestedNet = nowhereV3NetUDP
	}
	netName, err := nowhereV3Net(requestedNet)
	if err != nil {
		return nil, E.Cause(err, "nowhere: egress net")
	}
	if netName == nowhereV3NetUDP && !quicIncluded {
		return nil, C.ErrQUICNotIncluded
	}
	morphCipher, err := nowhereV3MorphCipher(options.Cipher)
	if err != nil {
		return nil, E.Cause(err, "nowhere: cipher")
	}
	morphGrade, err := nowhereV3MorphGrade(options.Grade)
	if err != nil {
		return nil, E.Cause(err, "nowhere: grade")
	}
	morphEnabled := resolveNowhereMorph(options.Morph, nowhereStackNw3)
	// Validate Nowhere 3.5 runtime env settings at construction time so a typo
	// fails config load instead of looping forever in run().
	if _, err := nwruntime.Load(options.Password, morphEnabled && netName == nowhereV3NetUDP); err != nil {
		return nil, E.Cause(err, "nowhere: egress runtime")
	}
	if morphEnabled && netName == nowhereV3NetTCP {
		if err := morph.ValidateTCPPreludeEnv(); err != nil {
			return nil, E.Cause(err, "nowhere: egress runtime")
		}
	}
	congestionControl, err := quicsettings.ParseCongestionControl(options.QUICCongestionControl)
	if err != nil {
		return nil, err
	}
	endpoint := options.ServerOptions.Build()
	egressDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:        ctx,
		Options:        options.DialerOptions,
		RemoteIsDomain: options.ServerIsDomain(),
	})
	if err != nil {
		return nil, E.Cause(err, "nowhere: build egress dialer")
	}
	// The Portal connection itself uses the system-selected source address;
	// dial4/dial6 only apply to the exit dials toward targets.
	tlsConfig, err := buildNowhereV3ClientTLS(ctx, logger, endpoint.String(), option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: options.ServerName,
		Insecure:   options.Insecure,
	}, options.Pin)
	if err != nil {
		return nil, err
	}
	morphKeys, err := nowhereV3MorphKeys(options.Password, morphCipher, morphGrade, morphEnabled && netName == nowhereV3NetUDP)
	if err != nil {
		return nil, E.Cause(err, "nowhere: morph keys")
	}
	egressInbound := &EgressInbound{
		Adapter:          inbound.NewAdapter(C.TypeNowhereEgress, tag),
		ctx:              ctx,
		logger:           logger,
		sharedKey:        options.Password,
		morph:            morphEnabled,
		morphCipher:      morphCipher,
		morphGrade:       morphGrade,
		portalAddr:       endpoint.String(),
		tlsConfig:        tlsConfig,
		datagramOverhead: nowhereV3DatagramOverhead(morphEnabled, netName),
		upstream:         newRouterNw3Upstream(tag, C.TypeNowhereEgress, "", router),
	}
	if netName == nowhereV3NetUDP {
		egressInbound.dialQUIC = func(dialCtx context.Context) (qio.Conn, error) {
			return dialNowhereV3QUICCarrier(dialCtx, egressDialer, endpoint, tlsConfig.Clone(), options.QUICOptions, congestionControl, morphKeys)
		}
	} else {
		// The vendored Egress derives the Morph keys, wraps the socket below
		// TLS and performs the TLS 1.3 handshake itself, so the host only
		// supplies the raw TCP dial.
		egressInbound.dialTCP = func(dialCtx context.Context, addr string) (net.Conn, error) {
			return egressDialer.DialContext(dialCtx, "tcp", M.ParseSocksaddr(addr))
		}
	}
	return egressInbound, nil
}

func (h *EgressInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	h.lifecycleMu.Lock()
	if h.closed {
		h.lifecycleMu.Unlock()
		return net.ErrClosed
	}
	if h.cancelRun != nil {
		h.lifecycleMu.Unlock()
		return nil
	}
	runCtx, cancelRun := context.WithCancel(h.ctx)
	done := make(chan struct{})
	h.runCtx = runCtx
	h.cancelRun = cancelRun
	h.done = done
	h.lifecycleMu.Unlock()
	go func() {
		defer close(done)
		h.run(runCtx)
	}()
	if scope != nil {
		scope.Add(h.Close)
	}
	return nil
}

// run owns the registration: egress.Run dials the Portal over the configured
// carrier and serves flows until the connection drops (QUIC) or the TLS
// supervisor stops. Every stop returns here, waits out the cooldown, and dials
// again, so a restarted Portal is picked up without operator action. The core
// owns the per-carrier retry loops, so this loop mostly sees construction
// errors.
func (h *EgressInbound) run(ctx context.Context) {
	for {
		err := egress.Run(ctx, egress.Config{
			SharedKey:        h.sharedKey,
			Morph:            h.morph,
			MorphCipher:      h.morphCipher,
			MorphGrade:       h.morphGrade,
			PortalAddr:       h.portalAddr,
			TLS:              h.tlsConfig,
			DialQUIC:         h.dialQUIC,
			DialTCP:          h.dialTCP,
			Upstream:         h.upstream,
			DatagramOverhead: h.datagramOverhead,
		})
		if ctx.Err() != nil {
			return
		}
		switch {
		case errors.Is(err, egress.ErrBusy):
			h.logger.Warn("nowhere egress: portal pending set is full; retrying")
		case err != nil:
			h.logger.Warn(E.Cause(err, "nowhere egress: registration dropped; reconnecting"))
		default:
			h.logger.Warn("nowhere egress: registration closed; reconnecting")
		}
		timer := time.NewTimer(nowhereEgressReconnectDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (h *EgressInbound) Close() error {
	h.lifecycleMu.Lock()
	h.closed = true
	cancelRun := h.cancelRun
	done := h.done
	h.lifecycleMu.Unlock()
	if cancelRun != nil {
		cancelRun()
	}
	if done != nil {
		<-done
	}
	return nil
}

var _ adapter.Inbound = (*EgressInbound)(nil)
