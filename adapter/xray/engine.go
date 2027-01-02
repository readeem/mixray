package xray

import (
	"context"
	"crypto/x509"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/readeem/mixray/adapter"
	"github.com/readeem/mixray/adapter/outbound"
	"github.com/readeem/mixray/common/structure"
	"github.com/readeem/mixray/component/ca"
	"github.com/readeem/mixray/component/dialer"
	"github.com/readeem/mixray/component/proxydialer"
	"github.com/readeem/mixray/component/resolver"
	C "github.com/readeem/mixray/constant"
	P "github.com/readeem/mixray/constant/provider"
	"github.com/readeem/mixray/log"
	"github.com/readeem/mixray/tunnel"
)

// activeEngine stores 0 for xray (default) and 1 for mihomo.
var activeEngine atomic.Int32

func Engine() C.Engine {
	if activeEngine.Load() == 1 {
		return C.EngineMihomo
	}
	return C.EngineXray
}

func SetEngine(engine C.Engine) {
	if engine == C.EngineMihomo {
		activeEngine.Store(1)
	} else {
		activeEngine.Store(0)
	}
}

type ProxySpec struct {
	Name    string
	Type    string
	Options map[string]any
}

type ParsedProxy struct {
	Proxy   C.Proxy
	Mapping map[string]any
}

type PrepareProxies func([]ParsedProxy)

// PrepareBatches binds trust policy to a parsed config and its providers.
// Preparation leaves sockets and Xray engines unopened until the first dial.
func PrepareBatches(customTrust bool) PrepareProxies {
	return prepareBatches(customTrust, sync.OnceValue(ca.NewCertPool))
}

func prepareBatches(customTrust bool, roots func() *x509.CertPool) PrepareProxies {
	keepNativeTrust := customTrust || ca.DisableSystemCa || ca.DisableEmbedCa
	return func(proxies []ParsedProxy) {
		decoder := structure.NewDecoder(structure.Option{WeaklyTypedInput: true})
		for _, entry := range proxies {
			proxy := entry.Proxy.(*adapter.Proxy)
			kind, _ := entry.Mapping["type"].(string)
			meta, ok := xrayProtocols[kind]
			if !ok {
				continue
			}
			options := maps.Clone(entry.Mapping)
			delete(options, "name")
			delete(options, "type")
			if !normalizeOptions(decoder, options) || !meta.usesNativeTLSName(options) {
				continue
			}
			batch := &outboundBatch{
				spec: ProxySpec{Name: proxy.Name(), Type: kind, Options: options},
				refs: 1,
			}
			if meta.usesCertificateAuthorities(options) {
				if keepNativeTrust {
					continue
				}
				batch.roots = roots
				batch.useRoots = true
			}

			bo := &batchedOutbound{ProxyAdapter: proxy.ProxyAdapter.(outbound.ProxyAdapter)}
			bo.batch.Store(batch)
			proxy.ProxyAdapter = bo
		}
	}
}

// Start eagerly initializes every Xray outbound batch in proxies and returns
// the first startup error instead of deferring initialization to the first dial.
func Start(proxies map[string]C.Proxy) error {
	seen := make(map[*outboundBatch]struct{})
	for _, proxy := range proxies {
		bo := batchOf(proxy)
		if bo == nil {
			continue
		}
		batch := bo.batch.Load()
		if batch == nil {
			continue
		}
		if _, ok := seen[batch]; ok {
			continue
		}
		seen[batch] = struct{}{}
		if err := batch.start(); err != nil {
			return err
		}
	}
	return nil
}

// Stop closes any running Xray engine for batches in proxies without retiring
// them, so a subsequent switch back to EngineXray can start them again.
func Stop(proxies map[string]C.Proxy) {
	seen := make(map[*outboundBatch]struct{})
	for _, proxy := range proxies {
		bo := batchOf(proxy)
		if bo == nil {
			continue
		}
		batch := bo.batch.Load()
		if batch == nil {
			continue
		}
		if _, ok := seen[batch]; ok {
			continue
		}
		seen[batch] = struct{}{}
		batch.stop()
	}
}

// Reset detaches every active Xray outbound batch in proxies and providers
// synchronously so subsequent dials start fresh, and closes the old engines
// asynchronously so network-change callbacks do not block on session teardown.
func Reset(proxies map[string]C.Proxy, providers map[string]P.ProxyProvider) {
	seen := make(map[*outboundBatch]struct{})
	var engines []*Outbounds
	collect := func(proxy C.Proxy) {
		bo := batchOf(proxy)
		if bo == nil {
			return
		}
		batch := bo.batch.Load()
		if batch == nil {
			return
		}
		if _, ok := seen[batch]; ok {
			return
		}
		seen[batch] = struct{}{}
		if engine := batch.detach(); engine != nil {
			engines = append(engines, engine)
		}
	}
	for _, proxy := range proxies {
		collect(proxy)
	}
	for _, provider := range providers {
		for _, proxy := range provider.Proxies() {
			collect(proxy)
		}
	}
	if len(engines) == 0 {
		return
	}
	go func() {
		for _, engine := range engines {
			if err := engine.Close(); err != nil {
				log.Warnln("Closing Xray outbounds: %s", err)
			}
		}
	}()
}

func RetireProxy(proxy C.Proxy) {
	if proxy == nil {
		return
	}
	if owned, ok := proxy.Adapter().(interface{ Retire() }); ok {
		owned.Retire()
	}
}

func batchOf(proxy C.Proxy) *batchedOutbound {
	if proxy == nil {
		return nil
	}
	bo, _ := proxy.Adapter().(*batchedOutbound)
	return bo
}

func (p *batchedOutbound) ProbeMeta(metadata *C.Metadata) outbound.ProbeMeta {
	meta := p.ProxyAdapter.ProbeMeta(metadata)
	if Engine() != C.EngineXray || len(meta.Peers) != 1 || meta.Peers[0].Packet {
		return meta
	}
	batch := p.batch.Load()
	if batch == nil {
		return meta
	}
	options := fields(batch.spec.Options)
	switch options.string("network") {
	case "xhttp", "splithttp":
		alpn, _ := options["alpn"].([]any)
		if options["tls"] == true && len(options.object("reality-opts")) == 0 &&
			slices.Equal(alpn, []any{"h3"}) {
			meta.Peers = append(meta.Peers, outbound.ProbePeer{Address: p.Addr(), Packet: true})
		}
	}
	return meta
}

func (p *batchedOutbound) PrepareProbeAdapter(ctx context.Context, hop C.Dialer, lookup bool) (C.ProxyAdapter, func(), error) {
	if Engine() != C.EngineXray {
		return nil, nil, nil
	}
	batch := p.batch.Load()
	if batch == nil {
		return nil, nil, net.ErrClosed
	}
	active, err := batch.get(p.Name())
	if err != nil || active == nil {
		return nil, nil, err
	}
	if !lookup && hop == nil {
		return &preferredOutbound{ProxyAdapter: p.ProxyAdapter, native: active, diagnose: true}, nil, nil
	}
	batch.mu.Lock()
	spec, roots := batch.spec, batch.roots
	batch.mu.Unlock()
	var trust *x509.CertPool
	if roots != nil {
		trust = roots()
	}
	owner, err := New([]ProxySpec{spec}, probeNetwork{ctx, MihomoNetwork{Dialer: hop}}, trust)
	if err != nil {
		return nil, nil, err
	}
	prepared := &preferredOutbound{ProxyAdapter: p.ProxyAdapter, native: owner.Get(spec.Name), diagnose: true}
	return prepared, func() { _ = owner.Close() }, nil
}

type probeNetwork struct {
	request context.Context
	MihomoNetwork
}

func (n probeNetwork) DialContext(_ context.Context, address string, options SocketOptions) (net.Conn, error) {
	return n.MihomoNetwork.DialContext(n.request, address, options)
}

func (n probeNetwork) ListenPacket(_ context.Context, address string, options SocketOptions) (net.PacketConn, *net.UDPAddr, error) {
	return n.MihomoNetwork.ListenPacket(n.request, address, options)
}

// AdoptBatches reuses active Xray outbounds whose normalized proxy spec and
// trust policy are unchanged across a reload, keeping live connections open.
func AdoptBatches(oldProxies map[string]C.Proxy, oldProviders map[string]P.ProxyProvider, newProxies map[string]C.Proxy, newProviders map[string]P.ProxyProvider) {
	adoptBatches(collectProxies(oldProxies, oldProviders), collectProxies(newProxies, newProviders))
}

// AdoptSlice reuses active Xray outbounds across a single provider refresh.
func AdoptSlice(oldProxies, newProxies []C.Proxy) {
	adoptBatches(oldProxies, newProxies)
}

func collectProxies(proxies map[string]C.Proxy, providers map[string]P.ProxyProvider) []C.Proxy {
	list := make([]C.Proxy, 0, len(proxies))
	for _, proxy := range proxies {
		list = append(list, proxy)
	}
	for _, provider := range providers {
		list = append(list, provider.Proxies()...)
	}
	return list
}

func adoptBatches(oldProxies, newProxies []C.Proxy) {
	if len(oldProxies) == 0 || len(newProxies) == 0 {
		return
	}
	seenOld := make(map[*outboundBatch]struct{})
	oldByName := make(map[string][]*outboundBatch)
	for _, proxy := range oldProxies {
		bo := batchOf(proxy)
		if bo == nil {
			continue
		}
		batch := bo.batch.Load()
		if batch == nil {
			continue
		}
		if _, seen := seenOld[batch]; seen {
			continue
		}
		seenOld[batch] = struct{}{}
		if batch.adoptable() {
			oldByName[batch.spec.Name] = append(oldByName[batch.spec.Name], batch)
		}
	}
	if len(oldByName) == 0 {
		return
	}
	seenNew := make(map[*batchedOutbound]struct{})
	claimed := make(map[*outboundBatch]struct{})
	for _, proxy := range newProxies {
		bo := batchOf(proxy)
		if bo == nil {
			continue
		}
		if _, seen := seenNew[bo]; seen {
			continue
		}
		seenNew[bo] = struct{}{}
		current := bo.batch.Load()
		if current == nil {
			continue
		}
		for _, oldBatch := range oldByName[current.spec.Name] {
			if _, used := claimed[oldBatch]; used {
				continue
			}
			if current == oldBatch {
				claimed[oldBatch] = struct{}{}
				break
			}
			if !oldBatch.sameSpec(current) {
				continue
			}
			if !oldBatch.tryAcquire() {
				continue
			}
			if !bo.adopt(oldBatch) {
				oldBatch.release()
				break
			}
			claimed[oldBatch] = struct{}{}
			break
		}
	}
}

func Wrap(base outbound.ProxyAdapter, native *Outbound) outbound.ProxyAdapter {
	return &preferredOutbound{ProxyAdapter: base, native: native}
}

type preferredOutbound struct {
	outbound.ProxyAdapter
	native   *Outbound
	diagnose bool
}

func (p *preferredOutbound) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	host := metadata.Host
	if host == "" {
		host = metadata.DstIP.String()
	}
	conn, err := p.native.dialContext(ctx, host, metadata.DstPort, p.diagnose)
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, p), nil
}

func (p *preferredOutbound) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	target := metadata.Clone()
	if err := p.ResolveUDP(ctx, target); err != nil {
		return nil, err
	}
	conn, err := p.native.ListenPacket(ctx, target.UDPAddr())
	if err != nil {
		return nil, err
	}
	return outbound.NewPacketConn(conn, p), nil
}

type MihomoNetwork struct {
	Dialer C.Dialer
}

var _ Network = MihomoNetwork{}

func (n MihomoNetwork) DialContext(ctx context.Context, address string, options SocketOptions) (net.Conn, error) {
	if options.Bootstrap {
		ctx = WithBootstrapLookup(ctx)
	}
	opts := []dialer.Option{
		dialer.WithResolver(resolver.ProxyServer()),
		dialer.WithTFO(options.TFO), dialer.WithMPTCP(options.MPTCP),
	}
	switch options.IPVersion {
	case "ipv4":
		opts = append(opts, dialer.WithOnlySingleStack(true))
	case "ipv6":
		opts = append(opts, dialer.WithOnlySingleStack(false))
	case "ipv4-prefer":
		opts = append(opts, dialer.WithPreferIPv4())
	case "ipv6-prefer":
		opts = append(opts, dialer.WithPreferIPv6())
	}
	if hop := n.hop(options); hop != nil {
		return hop.DialContext(ctx, "tcp", address)
	}
	return dialer.DialContext(ctx, "tcp", address, opts...)
}

func (m MihomoNetwork) ListenPacket(ctx context.Context, address string, options SocketOptions) (net.PacketConn, *net.UDPAddr, error) {
	if options.Bootstrap {
		ctx = WithBootstrapLookup(ctx)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		r := resolver.ProxyServer()
		switch options.IPVersion {
		case "ipv4":
			ip, err = resolver.ResolveIPv4WithResolver(ctx, host, r)
		case "ipv6":
			ip, err = resolver.ResolveIPv6WithResolver(ctx, host, r)
		case "ipv4-prefer":
			ip, err = resolver.ResolveIPv4WithResolver(ctx, host, r)
			if err != nil {
				ip, err = resolver.ResolveIPv6WithResolver(ctx, host, r)
			}
		case "ipv6-prefer":
			ip, err = resolver.ResolveIPv6WithResolver(ctx, host, r)
			if err != nil {
				ip, err = resolver.ResolveIPv4WithResolver(ctx, host, r)
			}
		default:
			ip, err = resolver.ResolveIPWithResolver(ctx, host, r)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	remote := netip.AddrPortFrom(ip.Unmap(), uint16(n))
	network := "udp4"
	if remote.Addr().Is6() {
		network = "udp6"
	}
	if hop := m.hop(options); hop != nil {
		conn, err := hop.ListenPacket(ctx, network, "", remote)
		return conn, net.UDPAddrFromAddrPort(remote), err
	}
	conn, err := dialer.ListenPacket(ctx, network, "", remote)
	return conn, net.UDPAddrFromAddrPort(remote), err
}

func (n MihomoNetwork) hop(options SocketOptions) C.Dialer {
	if n.Dialer != nil {
		return n.Dialer
	}
	if options.DialerProxy == "" {
		return nil
	}
	return proxydialer.NewByName(options.DialerProxy, tunnel.Tunnel)
}

// Keep unsupported keys for Xray's allowlist and preserve the provider's original mapping.
func normalizeOptions(decoder *structure.Decoder, options map[string]any) bool {
	for key, value := range options {
		if value == nil {
			return false
		}
		var err error
		switch key {
		case "port", "alterId", "max-early-data":
			options[key], err = decodeOption[int](decoder, value)
		case "tls", "udp", "tfo", "mptcp", "xudp", "skip-cert-verify", "no-grpc-header", "support-x25519mlkem768":
			options[key], err = decodeOption[bool](decoder, value)
		case "alpn":
			var protocols []string
			protocols, err = decodeOption[[]string](decoder, value)
			alpn := make([]any, len(protocols))
			for i, protocol := range protocols {
				alpn[i] = protocol
			}
			options[key] = alpn
		case "ws-opts", "grpc-opts", "xhttp-opts", "reality-opts":
			nested, ok := value.(map[string]any)
			if !ok {
				return false
			}
			nested = maps.Clone(nested)
			if !normalizeOptions(decoder, nested) {
				return false
			}
			options[key] = nested
		case "headers":
			var headers map[string]string
			headers, err = decodeOption[map[string]string](decoder, value)
			fields := make(map[string]any, len(headers))
			for name, header := range headers {
				fields[name] = header
			}
			options[key] = fields
		default:
			if _, ok := value.(string); !ok {
				return false
			}
		}
		if err != nil {
			return false
		}
	}
	return true
}

func decodeOption[T any](decoder *structure.Decoder, value any) (T, error) {
	var field struct{ Value T }
	err := decoder.Decode(map[string]any{"Value": value}, &field)
	return field.Value, err
}

type outboundBatch struct {
	mu       sync.Mutex
	spec     ProxySpec
	roots    func() *x509.CertPool
	useRoots bool
	refs     int
	started  bool
	engine   *Outbounds
	startErr error
	retired  bool
}

func (b *outboundBatch) adoptable() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.retired && b.startErr == nil && b.refs > 0
}

func (b *outboundBatch) tryAcquire() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired || b.startErr != nil || b.refs <= 0 {
		return false
	}
	b.refs++
	return true
}

func (b *outboundBatch) sameSpec(other *outboundBatch) bool {
	return b.useRoots == other.useRoots && reflect.DeepEqual(b.spec, other.spec)
}

func (b *outboundBatch) ensureStartedLocked() error {
	if b.retired {
		return net.ErrClosed
	}
	// Validation and rejected updates never start engines.
	if !b.started {
		b.started = true
		var roots *x509.CertPool
		if b.roots != nil {
			roots = b.roots()
		}
		engine, err := newOutbounds([]ProxySpec{b.spec}, MihomoNetwork{}, roots)
		if err != nil {
			log.Warnln("Xray outbounds unavailable: %s", err)
		}
		b.engine = engine
		b.startErr = err
	}
	return b.startErr
}

var newOutbounds = New

func (b *outboundBatch) start() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ensureStartedLocked()
}

func (b *outboundBatch) get(name string) (*Outbound, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired {
		return nil, net.ErrClosed
	}
	_ = b.ensureStartedLocked()
	if b.engine == nil {
		return nil, nil
	}
	return b.engine.Get(name), nil
}

func (b *outboundBatch) detach() *Outbounds {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired {
		return nil
	}
	b.started = false
	b.startErr = nil
	engine := b.engine
	b.engine = nil
	return engine
}

func (b *outboundBatch) stop() {
	if engine := b.detach(); engine != nil {
		if err := engine.Close(); err != nil {
			log.Warnln("Closing Xray outbounds: %s", err)
		}
	}
}

func (b *outboundBatch) release() {
	b.mu.Lock()
	if b.retired {
		b.mu.Unlock()
		return
	}
	b.refs--
	if b.refs > 0 {
		b.mu.Unlock()
		return
	}
	b.retired = true
	b.started = true
	b.startErr = nil
	b.roots = nil
	engine := b.engine
	b.engine = nil
	b.mu.Unlock()
	if engine != nil {
		if err := engine.Close(); err != nil {
			log.Warnln("Closing Xray outbounds: %s", err)
		}
	}
}

type batchedOutbound struct {
	outbound.ProxyAdapter
	mu      sync.Mutex
	batch   atomic.Pointer[outboundBatch]
	retired bool
}

func (p *batchedOutbound) active() (outbound.ProxyAdapter, error) {
	if Engine() != C.EngineXray {
		return p.ProxyAdapter, nil
	}
	batch := p.batch.Load()
	if batch == nil {
		return p.ProxyAdapter, net.ErrClosed
	}
	native, err := batch.get(p.Name())
	if err != nil || native == nil {
		return p.ProxyAdapter, err
	}
	return Wrap(p.ProxyAdapter, native), nil
}

func (p *batchedOutbound) adopt(next *outboundBatch) bool {
	p.mu.Lock()
	if p.retired {
		p.mu.Unlock()
		return false
	}
	prev := p.batch.Swap(next)
	p.mu.Unlock()
	if prev != nil {
		prev.release()
	}
	return true
}

func (p *batchedOutbound) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	proxy, err := p.active()
	if err != nil {
		return nil, err
	}
	return proxy.DialContext(ctx, metadata)
}

func (p *batchedOutbound) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	proxy, err := p.active()
	if err != nil {
		return nil, err
	}
	return proxy.ListenPacketContext(ctx, metadata)
}

var _ outbound.ConnectionResetter = (*batchedOutbound)(nil)

func (p *batchedOutbound) ResetConnection() {
	if resetter, ok := p.ProxyAdapter.(outbound.ConnectionResetter); ok {
		resetter.ResetConnection()
	}
}

func (p *batchedOutbound) Retire() {
	p.mu.Lock()
	if p.retired {
		p.mu.Unlock()
		return
	}
	p.retired = true
	batch := p.batch.Load()
	p.mu.Unlock()
	if batch != nil {
		batch.release()
	}
}
