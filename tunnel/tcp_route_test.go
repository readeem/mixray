package tunnel_test

import (
	"net/netip"
	"testing"

	"github.com/readeem/mixray/adapter"
	"github.com/readeem/mixray/adapter/outbound"
	"github.com/readeem/mixray/component/resolver"
	"github.com/readeem/mixray/component/trie"
	"github.com/readeem/mixray/constant"
	"github.com/readeem/mixray/tunnel"
)

func TestResolveTCPRouteReturnsStaticHostsDialDestination(t *testing.T) {
	previousHosts := resolver.DefaultHosts()
	previousProxies := tunnel.Proxies()
	t.Cleanup(func() {
		resolver.SetDefaultHosts(previousHosts)
		tunnel.UpdateProxies(previousProxies, nil)
		tunnel.OnSuspend()
	})
	tunnel.OnRunning()
	ip := netip.MustParseAddr("192.0.2.42")
	hosts := trie.New[resolver.HostValue]()
	if err := hosts.Insert("target.example", resolver.HostValue{IPs: []netip.Addr{ip}}); err != nil {
		t.Fatal(err)
	}
	resolver.SetDefaultHosts(resolver.NewHosts(hosts))
	proxy := adapter.NewProxy(outbound.NewDirect())
	tunnel.UpdateProxies(map[string]constant.Proxy{proxy.Name(): proxy}, nil)
	metadata := &constant.Metadata{Type: constant.INNER, Host: "target.example", DstPort: 443, SpecialProxy: proxy.Name()}
	got, _, err := tunnel.ResolveTCPRoute(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if got != proxy || metadata.Host != "" || metadata.DstIP != ip || metadata.DNSMode != constant.DNSHosts {
		t.Fatalf("probe destination = %s with DNS mode %v", metadata.RemoteAddress(), metadata.DNSMode)
	}
}
