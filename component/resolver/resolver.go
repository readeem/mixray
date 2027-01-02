package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/readeem/mixray/common/atomic"
	"github.com/readeem/mixray/common/utils"
	"github.com/readeem/mixray/component/trie"

	"github.com/metacubex/randv2"
	"github.com/miekg/dns"
)

var (
	stateMu sync.RWMutex

	defaultResolver         Resolver
	proxyServerHostResolver Resolver
	directHostResolver      Resolver
	defaultHosts            = NewHosts(trie.New[HostValue]())

	// SystemResolver always using system dns, and was init in dns module
	SystemResolver Resolver

	disableIPv6 = atomic.NewBool(true)

	// DefaultDNSTimeout defined the default dns request timeout
	DefaultDNSTimeout = time.Second * 5
)

func Default() Resolver {
	stateMu.RLock()
	r := defaultResolver
	stateMu.RUnlock()
	return r
}

func ProxyServer() Resolver {
	stateMu.RLock()
	r := proxyServerHostResolver
	stateMu.RUnlock()
	return r
}

func SetProxyServer(r Resolver) {
	stateMu.Lock()
	proxyServerHostResolver = r
	stateMu.Unlock()
}

func Direct() Resolver {
	stateMu.RLock()
	r := directHostResolver
	stateMu.RUnlock()
	return r
}

func DefaultHosts() Hosts {
	stateMu.RLock()
	h := defaultHosts
	stateMu.RUnlock()
	return h
}

func SetDefaultHosts(h Hosts) {
	stateMu.Lock()
	defaultHosts = h
	stateMu.Unlock()
}

func DisableIPv6() bool {
	return disableIPv6.Load()
}

func SetDisableIPv6(disabled bool) {
	disableIPv6.Store(disabled)
}

func SetDNS(def, proxy, direct Resolver, mapper Enhancer, service Service, useSysHosts bool) {
	stateMu.Lock()
	defaultResolver = def
	proxyServerHostResolver = proxy
	directHostResolver = direct
	defaultHostMapper = mapper
	defaultService = service
	stateMu.Unlock()
	useSystemHosts.Store(useSysHosts)
}

var (
	ErrIPNotFound   = errors.New("couldn't find ip")
	ErrIPVersion    = errors.New("ip version error")
	ErrIPv6Disabled = errors.New("ipv6 disabled")
)

type Resolver interface {
	LookupIP(ctx context.Context, host string) (ips []netip.Addr, err error)
	LookupIPv4(ctx context.Context, host string) (ips []netip.Addr, err error)
	LookupIPv6(ctx context.Context, host string) (ips []netip.Addr, err error)
	ResolveECH(ctx context.Context, host string) ([]byte, error)
	ExchangeContext(ctx context.Context, m *dns.Msg) (msg *dns.Msg, err error)
	Invalid() bool
	ClearCache()
	ResetConnection()
}

type lookupResolverKey struct{}

// WithLookupResolver applies an isolated resolver to lookups made for this dial.
func WithLookupResolver(ctx context.Context, r Resolver) context.Context {
	return context.WithValue(ctx, lookupResolverKey{}, r)
}

func lookupResolver(ctx context.Context, fallback Resolver) Resolver {
	if r, ok := ctx.Value(lookupResolverKey{}).(Resolver); ok {
		return r
	}
	return fallback
}

// LookupIPv4WithResolver same as LookupIPv4, but with a resolver
func LookupIPv4WithResolver(ctx context.Context, host string, r Resolver) ([]netip.Addr, error) {
	r = lookupResolver(ctx, r)
	hosts := DefaultHosts()
	if node, ok := hosts.Search(host, false); ok {
		if addrs := utils.Filter(node.IPs, func(ip netip.Addr) bool {
			return ip.Is4()
		}); len(addrs) > 0 {
			return addrs, nil
		}
	}

	ip, err := netip.ParseAddr(host)
	if err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			return []netip.Addr{ip}, nil
		}
		return []netip.Addr{}, ErrIPVersion
	}

	if r != nil && r.Invalid() {
		return r.LookupIPv4(ctx, host)
	}

	return SystemResolver.LookupIPv4(ctx, host)
}

// LookupIPv4 with a host, return ipv4 list
func LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return LookupIPv4WithResolver(ctx, host, Default())
}

// ResolveIPv4WithResolver same as ResolveIPv4, but with a resolver
func ResolveIPv4WithResolver(ctx context.Context, host string, r Resolver) (netip.Addr, error) {
	ips, err := LookupIPv4WithResolver(ctx, host, r)
	if err != nil {
		return netip.Addr{}, err
	} else if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrIPNotFound, host)
	}
	return ips[randv2.IntN(len(ips))], nil
}

// ResolveIPv4 with a host, return ipv4
func ResolveIPv4(ctx context.Context, host string) (netip.Addr, error) {
	return ResolveIPv4WithResolver(ctx, host, Default())
}

// LookupIPv6WithResolver same as LookupIPv6, but with a resolver
func LookupIPv6WithResolver(ctx context.Context, host string, r Resolver) ([]netip.Addr, error) {
	r = lookupResolver(ctx, r)
	if DisableIPv6() {
		return nil, ErrIPv6Disabled
	}

	hosts := DefaultHosts()
	if node, ok := hosts.Search(host, false); ok {
		if addrs := utils.Filter(node.IPs, func(ip netip.Addr) bool {
			return ip.Is6()
		}); len(addrs) > 0 {
			return addrs, nil
		}
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			return []netip.Addr{ip}, nil
		}
		return nil, ErrIPVersion
	}

	if r != nil && r.Invalid() {
		return r.LookupIPv6(ctx, host)
	}

	return SystemResolver.LookupIPv6(ctx, host)
}

// LookupIPv6 with a host, return ipv6 list
func LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	return LookupIPv6WithResolver(ctx, host, Default())
}

// ResolveIPv6WithResolver same as ResolveIPv6, but with a resolver
func ResolveIPv6WithResolver(ctx context.Context, host string, r Resolver) (netip.Addr, error) {
	ips, err := LookupIPv6WithResolver(ctx, host, r)
	if err != nil {
		return netip.Addr{}, err
	} else if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrIPNotFound, host)
	}
	return ips[randv2.IntN(len(ips))], nil
}

func ResolveIPv6(ctx context.Context, host string) (netip.Addr, error) {
	return ResolveIPv6WithResolver(ctx, host, Default())
}

// LookupIPWithResolver same as LookupIP, but with a resolver
func LookupIPWithResolver(ctx context.Context, host string, r Resolver) ([]netip.Addr, error) {
	r = lookupResolver(ctx, r)
	hosts := DefaultHosts()
	if node, ok := hosts.Search(host, false); ok {
		return node.IPs, nil
	}

	if r != nil && r.Invalid() {
		if DisableIPv6() {
			return r.LookupIPv4(ctx, host)
		}
		return r.LookupIP(ctx, host)
	} else if DisableIPv6() {
		return LookupIPv4WithResolver(ctx, host, r)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return []netip.Addr{ip}, nil
	}

	return SystemResolver.LookupIP(ctx, host)
}

// LookupIP with a host, return ip
func LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return LookupIPWithResolver(ctx, host, Default())
}

// ResolveIPWithResolver same as ResolveIP, but with a resolver
func ResolveIPWithResolver(ctx context.Context, host string, r Resolver) (netip.Addr, error) {
	ips, err := LookupIPWithResolver(ctx, host, r)
	if err != nil {
		return netip.Addr{}, err
	} else if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrIPNotFound, host)
	}
	ipv4s, ipv6s := SortationAddr(ips)
	if len(ipv4s) > 0 {
		return ipv4s[randv2.IntN(len(ipv4s))], nil
	}
	return ipv6s[randv2.IntN(len(ipv6s))], nil
}

// ResolveIP with a host, return ip and priority return TypeA
func ResolveIP(ctx context.Context, host string) (netip.Addr, error) {
	return ResolveIPWithResolver(ctx, host, Default())
}

// ResolveIPPrefer6WithResolver same as ResolveIP, but with a resolver
func ResolveIPPrefer6WithResolver(ctx context.Context, host string, r Resolver) (netip.Addr, error) {
	ips, err := LookupIPWithResolver(ctx, host, r)
	if err != nil {
		return netip.Addr{}, err
	} else if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrIPNotFound, host)
	}
	ipv4s, ipv6s := SortationAddr(ips)
	if len(ipv6s) > 0 {
		return ipv6s[randv2.IntN(len(ipv6s))], nil
	}
	return ipv4s[randv2.IntN(len(ipv4s))], nil
}

// ResolveIPPrefer6 with a host, return ip and priority return TypeAAAA
func ResolveIPPrefer6(ctx context.Context, host string) (netip.Addr, error) {
	return ResolveIPPrefer6WithResolver(ctx, host, Default())
}

func ResolveECHWithResolver(ctx context.Context, host string, r Resolver) ([]byte, error) {
	r = lookupResolver(ctx, r)
	if r != nil && r.Invalid() {
		return r.ResolveECH(ctx, host)
	}
	return SystemResolver.ResolveECH(ctx, host)
}

func ResolveECH(ctx context.Context, host string) ([]byte, error) {
	return ResolveECHWithResolver(ctx, host, Default())
}

func ClearCache() {
	if r := Default(); r != nil {
		go r.ClearCache()
	}
	go SystemResolver.ClearCache() // SystemResolver unneeded check nil
}

func ResetConnection() {
	if r := Default(); r != nil {
		go r.ResetConnection()
	}
	go SystemResolver.ResetConnection() // SystemResolver unneeded check nil
}

func SortationAddr(ips []netip.Addr) (ipv4s, ipv6s []netip.Addr) {
	for _, v := range ips {
		if v.Unmap().Is4() {
			ipv4s = append(ipv4s, v)
		} else {
			ipv6s = append(ipv6s, v)
		}
	}
	return
}
