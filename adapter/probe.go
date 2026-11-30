package adapter

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/readeem/mixray/adapter/outbound"
	"github.com/readeem/mixray/component/dialer"
	"github.com/readeem/mixray/component/proxydialer"
	"github.com/readeem/mixray/component/resolver"
	C "github.com/readeem/mixray/constant"
)

type ProbeDNS struct {
	Resolver    resolver.Resolver
	PrepareHost func(string) (bool, error)
	PrepareECH  func(string) error
}

// PrepareProbe selects group members and resolves their endpoints before dialing.
// When DNS yields several possible packet destinations, each gets its own route.
func PrepareProbe(proxy C.Proxy, metadata *C.Metadata, proxies map[string]C.Proxy, dns ProbeDNS) (func(context.Context) (C.Conn, error), error) {
	route, err := prepareProbe(proxy, metadata, proxies, dns, make(map[C.ProxyAdapter]bool))
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (C.Conn, error) {
		ctx, cancel := context.WithCancel(resolver.WithLookupResolver(ctx, dns.Resolver))
		resources := &probeResources{releases: []func(){cancel}}
		bound, err := route.bind(ctx, resources)
		if err != nil {
			resources.close()
			return nil, err
		}
		conn, err := bound.DialContext(ctx, metadata)
		if err != nil {
			resources.close()
			return nil, err
		}
		return &probeConn{Conn: conn, close: sync.OnceValue(func() error {
			err := conn.Close()
			resources.close()
			return err
		})}, nil
	}, nil
}

type probeResources struct {
	mu       sync.Mutex
	closed   bool
	releases []func()
}

func (r *probeResources) add(release func()) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		release()
		return net.ErrClosed
	}
	r.releases = append(r.releases, release)
	r.mu.Unlock()
	return nil
}

func (r *probeResources) close() {
	r.mu.Lock()
	r.closed = true
	releases := r.releases
	r.releases = nil
	r.mu.Unlock()
	for _, release := range slices.Backward(releases) {
		release()
	}
}

type probeDestination struct {
	network C.NetWork
	address string
}

type probeRoute struct {
	proxy    C.Proxy
	groups   []C.Proxy
	hops     map[probeDestination]probeHopRoute
	firstHop probeDestination
	config   map[string]any
	meta     outbound.ProbeMeta
	lookup   bool
}

func prepareProbe(proxy C.Proxy, metadata *C.Metadata, proxies map[string]C.Proxy, dns ProbeDNS, seen map[C.ProxyAdapter]bool) (*probeRoute, error) {
	route := &probeRoute{}
	for {
		if proxy == nil || seen[proxy.Adapter()] {
			return nil, errors.New("proxy route unavailable")
		}
		seen[proxy.Adapter()] = true
		member := proxy.Unwrap(metadata, true)
		if member == nil {
			break
		}
		route.groups = append(route.groups, proxy)
		proxy = member
	}
	route.proxy = proxy
	configured := proxy
	if wrapped, ok := proxy.(interface{ ProxyForProbe() C.Proxy }); ok {
		configured = wrapped.ProxyForProbe()
	}
	if parsed, ok := configured.(*Proxy); ok {
		route.config = parsed.probeConfig
	}
	if adapter, ok := proxy.Adapter().(outbound.ProxyAdapter); ok {
		route.meta = adapter.ProbeMeta(metadata)
	} else if _, _, err := net.SplitHostPort(proxy.Addr()); err == nil {
		route.meta.Peers = []outbound.ProbePeer{{Address: proxy.Addr()}}
	}
	if route.meta.UseLiveAdapter {
		return route, nil
	}

	var hop C.Proxy
	if name := proxy.ProxyInfo().DialerProxy; name != "" {
		hop = proxies[name]
		if hop == nil {
			return nil, errors.New("proxy route unavailable")
		}
		route.hops = make(map[probeDestination]probeHopRoute)
	}
	var hopErr error
	var hasHop bool
	for _, peer := range route.meta.Peers {
		host, port, err := net.SplitHostPort(peer.Address)
		if err != nil {
			return nil, err
		}
		if (hop == nil || peer.Packet) && dns.PrepareHost != nil {
			lookedUp, err := dns.PrepareHost(host)
			if err != nil {
				return nil, err
			}
			route.lookup = route.lookup || lookedUp
		}
		if hop == nil {
			continue
		}
		destinations := []probeDestination{{network: C.TCP, address: peer.Address}}
		if peer.Packet {
			destinations, err = probePacketDestinations(host, port, dns.Resolver)
			if err != nil {
				return nil, err
			}
		}
		for _, destination := range destinations {
			if _, prepared := route.hops[destination]; prepared {
				continue
			}
			target := &C.Metadata{Type: C.INNER, NetWork: destination.network}
			if err := target.SetRemoteAddress(destination.address); err != nil {
				return nil, err
			}
			child, err := prepareProbe(hop, target, proxies, dns, maps.Clone(seen))
			if err != nil {
				hopErr = err
			} else if !hasHop {
				hasHop = true
				route.firstHop = destination
			}
			route.hops[destination] = probeHopRoute{child, err}
		}
	}
	if hop != nil && !hasHop {
		if hopErr == nil {
			hopErr = errors.New("proxy route unavailable")
		}
		return nil, hopErr
	}
	if dns.PrepareECH != nil {
		for _, host := range route.meta.ECHHosts {
			if err := dns.PrepareECH(host); err != nil {
				return nil, err
			}
			route.lookup = true
		}
	}
	return route, nil
}

func probePacketDestinations(host, port string, lookup resolver.Resolver) ([]probeDestination, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []probeDestination{{network: C.UDP, address: net.JoinHostPort(ip.Unmap().String(), port)}}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
	defer cancel()
	if lookup == nil {
		lookup = resolver.ProxyServerHostResolver
	}
	ips, err := resolver.LookupIPWithResolver(ctx, host, lookup)
	if err != nil {
		return nil, err
	}
	var destinations []probeDestination
	for _, ip := range ips {
		ip = ip.Unmap()
		address := net.JoinHostPort(ip.String(), port)
		destinations = append(destinations, probeDestination{network: C.UDP, address: address})
		if ip4p, mappedPort := resolver.LookupIP4P(ip, port); ip4p != ip || mappedPort != port {
			address = net.JoinHostPort(ip4p.String(), mappedPort)
			destinations = append(destinations, probeDestination{network: C.UDP, address: address})
		}
	}
	return destinations, nil
}

type probeHopRoute struct {
	route *probeRoute
	err   error
}

type probeHop struct {
	targets map[probeDestination]func() (C.Dialer, error)
	first   func() (C.Dialer, error)
}

func (h probeHop) dialer(network C.NetWork, address string) (C.Dialer, error) {
	if bind := h.targets[probeDestination{network, address}]; bind != nil {
		return bind()
	}
	return h.first()
}

func (h probeHop) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	target := C.TCP
	if strings.HasPrefix(network, "udp") {
		target = C.UDP
	}
	hop, err := h.dialer(target, address)
	if err != nil {
		return nil, err
	}
	return hop.DialContext(ctx, network, address)
}

func (h probeHop) ListenPacket(ctx context.Context, network, address string, target netip.AddrPort) (net.PacketConn, error) {
	hop, err := h.dialer(C.UDP, netip.AddrPortFrom(target.Addr().Unmap(), target.Port()).String())
	if err != nil {
		return nil, err
	}
	return hop.ListenPacket(ctx, network, address, target)
}

func (p *probeRoute) bind(ctx context.Context, resources *probeResources) (C.ProxyAdapter, error) {
	if p.meta.UseLiveAdapter {
		return probeAdapter{ProxyAdapter: p.proxy, groups: p.groups, shared: true}, nil
	}
	var hop C.Dialer
	if p.hops != nil {
		hopResources := &probeResources{}
		if err := resources.add(hopResources.close); err != nil {
			return nil, err
		}
		targets := make(map[probeDestination]func() (C.Dialer, error), len(p.hops))
		for target, child := range p.hops {
			targets[target] = sync.OnceValues(func() (C.Dialer, error) {
				if child.err != nil {
					return nil, child.err
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				bound, err := child.route.bind(ctx, hopResources)
				if err != nil {
					return nil, err
				}
				return proxydialer.New(bound, true), nil
			})
		}
		hop = probeHop{targets, targets[p.firstHop]}
	}
	var proxy C.ProxyAdapter = p.proxy
	if engine, ok := p.proxy.Adapter().(interface {
		PrepareProbeAdapter(context.Context, C.Dialer, bool) (C.ProxyAdapter, func(), error)
	}); ok {
		prepared, release, err := engine.PrepareProbeAdapter(ctx, hop, p.lookup)
		if err != nil {
			return nil, err
		}
		if prepared != nil {
			if release != nil {
				if err := resources.add(release); err != nil {
					return nil, err
				}
			}
			return probeAdapter{ProxyAdapter: prepared, groups: p.groups}, nil
		}
	}
	if p.config != nil && (hop != nil || !p.meta.Reusable) {
		socket := hop
		if socket == nil {
			var opts []dialer.Option
			if adapter, ok := p.proxy.Adapter().(outbound.ProxyAdapter); ok {
				opts = adapter.DialOptions()
			}
			socket = dialer.NewDialer(opts...)
		}
		prepared, err := ParseProxy(p.config, WithDialerForAPI(probeSocket{ctx, socket}))
		if err != nil {
			return nil, err
		}
		if err := resources.add(func() { _ = prepared.Close() }); err != nil {
			return nil, err
		}
		proxy = prepared
	}
	return probeAdapter{ProxyAdapter: proxy, groups: p.groups}, nil
}

type probeSocket struct {
	request context.Context
	C.Dialer
}

func (d probeSocket) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := d.request.Err(); err != nil {
		return nil, err
	}
	dial, cancel := context.WithCancel(d.request)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	return d.Dialer.DialContext(dial, network, address)
}

func (d probeSocket) ListenPacket(_ context.Context, network, address string, target netip.AddrPort) (net.PacketConn, error) {
	return d.Dialer.ListenPacket(d.request, network, address, target)
}

type probeAdapter struct {
	C.ProxyAdapter
	groups []C.Proxy
	shared bool
}

func (p probeAdapter) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if p.shared {
		ctx = resolver.WithLookupResolver(ctx, nil)
	}
	conn, err := p.ProxyAdapter.DialContext(ctx, metadata)
	if err == nil {
		for _, group := range slices.Backward(p.groups) {
			conn.AppendToChains(group)
		}
	}
	return conn, err
}

func (p probeAdapter) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if p.shared {
		ctx = resolver.WithLookupResolver(ctx, nil)
	}
	conn, err := p.ProxyAdapter.ListenPacketContext(ctx, metadata)
	if err == nil {
		for _, group := range slices.Backward(p.groups) {
			conn.AppendToChains(group)
		}
	}
	return conn, err
}

type probeConn struct {
	C.Conn
	close func() error
}

func (c *probeConn) Close() error { return c.close() }

func (c *probeConn) Upstream() any { return c.Conn }
