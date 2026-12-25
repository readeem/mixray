//go:build linux

package sing_tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/readeem/mixray/component/keepalive"
	"github.com/readeem/mixray/component/mptcp"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/binaryutil"
	"github.com/metacubex/nftables/expr"
	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/control"
	"github.com/metacubex/sing/common/logger"
	"github.com/metacubex/sing/common/metadata"
	"golang.org/x/sys/unix"
)

type outputRedirectListener struct {
	family   nftables.TableFamily
	listener *net.TCPListener
}

type outputRedirect struct {
	ctx        context.Context
	cancel     context.CancelFunc
	tunOptions *tun.Options
	handler    tun.Handler
	logger     logger.Logger
	tableName  string

	listeners  []outputRedirectListener
	started    bool
	inShutdown atomic.Bool
	wg         sync.WaitGroup
}

var _ tun.AutoRedirect = (*outputRedirect)(nil)

func newOutputRedirect(
	ctx context.Context,
	tunOptions *tun.Options,
	handler tun.Handler,
	log logger.Logger,
	tableName string,
) (tun.AutoRedirect, error) {
	if len(tunOptions.Inet4Address) == 0 && len(tunOptions.Inet6Address) == 0 {
		return nil, errors.New("auto-redirect-output-only requires an inet4 or inet6 TUN address")
	}
	rctx, cancel := context.WithCancel(ctx)
	return &outputRedirect{
		ctx:        rctx,
		cancel:     cancel,
		tunOptions: tunOptions,
		handler:    handler,
		logger:     log,
		tableName:  tableName,
	}, nil
}

func (r *outputRedirect) Start() error {
	var listeners []outputRedirectListener
	closeListeners := func() {
		for _, l := range listeners {
			_ = l.listener.Close()
		}
	}

	var lc net.ListenConfig
	// SO_ORIGINAL_DST returns EOPNOTSUPP on MPTCP sockets; disable MPTCP on the
	// redirect listener so MPTCP clients fall back to plain TCP.
	mptcp.SetNetListenConfig(&lc, false)

	if len(r.tunOptions.Inet4Address) > 0 {
		l, err := lc.Listen(r.ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			closeListeners()
			return fmt.Errorf("listen ipv4 output redirect: %w", err)
		}
		listeners = append(listeners, outputRedirectListener{
			family:   nftables.TableFamilyIPv4,
			listener: l.(*net.TCPListener),
		})
	}
	if len(r.tunOptions.Inet6Address) > 0 {
		l, err := lc.Listen(r.ctx, "tcp6", "[::1]:0")
		if err != nil {
			closeListeners()
			return fmt.Errorf("listen ipv6 output redirect: %w", err)
		}
		listeners = append(listeners, outputRedirectListener{
			family:   nftables.TableFamilyIPv6,
			listener: l.(*net.TCPListener),
		})
	}

	r.listeners = listeners
	r.cleanupNFTables()
	if err := r.setupNFTables(); err != nil {
		r.cleanupNFTables()
		closeListeners()
		r.listeners = nil
		return err
	}

	r.started = true
	for _, l := range r.listeners {
		r.wg.Add(1)
		go r.acceptLoop(l.listener)
	}
	return nil
}

func (r *outputRedirect) Close() error {
	r.inShutdown.Store(true)
	r.cancel()
	if r.started {
		r.cleanupNFTables()
	}
	var errs []error
	for _, l := range r.listeners {
		if err := l.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	r.wg.Wait()
	return errors.Join(errs...)
}

func (r *outputRedirect) UpdateRouteAddressSet() {}

func (r *outputRedirect) acceptLoop(listener *net.TCPListener) {
	defer r.wg.Done()
	localAddr := listener.Addr().(*net.TCPAddr).AddrPort()
	var retryDelay time.Duration
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			if r.inShutdown.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			if retryDelay == 0 {
				retryDelay = 5 * time.Millisecond
			} else {
				retryDelay = min(retryDelay*2, time.Second)
			}
			r.logger.Error("output redirect accept: ", err)
			timer := time.NewTimer(retryDelay)
			select {
			case <-r.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		retryDelay = 0
		keepalive.TCPKeepAlive(conn)
		destination, err := control.GetOriginalDestination(conn)
		if err != nil || destination == localAddr {
			_ = conn.SetLinger(0)
			_ = conn.Close()
			if err != nil {
				r.logger.Error("process connection from ", conn.RemoteAddr(), ": invalid connection: ", err)
			}
			continue
		}
		md := metadata.Metadata{
			Protocol:    tun.ProtocolRedirect,
			Source:      metadata.SocksaddrFromNet(conn.RemoteAddr()).Unwrap(),
			Destination: metadata.SocksaddrFromNetIP(destination).Unwrap(),
		}
		go r.handler.NewConnection(r.ctx, conn, md)
	}
}

func (r *outputRedirect) setupNFTables() error {
	nft, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables: %w", err)
	}
	defer nft.CloseLasting()

	table := nft.AddTable(&nftables.Table{
		Name:   r.tableName,
		Family: nftables.TableFamilyINet,
	})
	chainOutput := nft.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    table,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityMangle,
		Type:     nftables.ChainTypeNAT,
	})
	ifname := nftablesIfname(r.tunOptions.Name)
	for _, l := range r.listeners {
		port := uint16(l.listener.Addr().(*net.TCPAddr).Port)
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chainOutput,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname},
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{uint8(l.family)}},
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
				&expr.Counter{},
				&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
				&expr.Redir{RegisterProtoMin: 1, Flags: unix.NF_NAT_RANGE_PROTO_SPECIFIED},
				&expr.Verdict{Kind: expr.VerdictReturn},
			},
		})
	}
	if err := nft.Flush(); err != nil {
		return fmt.Errorf("apply nftables output redirect: %w", err)
	}
	return nil
}

func (r *outputRedirect) cleanupNFTables() {
	nft, err := nftables.New()
	if err != nil {
		return
	}
	nft.DelTable(&nftables.Table{
		Name:   r.tableName,
		Family: nftables.TableFamilyINet,
	})
	_ = nft.Flush()
	_ = nft.CloseLasting()
}

func nftablesIfname(name string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b[:unix.IFNAMSIZ-1], name)
	return b
}
