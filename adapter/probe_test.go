package adapter_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/readeem/mixray/adapter"
	"github.com/readeem/mixray/adapter/outboundgroup"
	"github.com/readeem/mixray/adapter/provider"
	"github.com/readeem/mixray/adapter/xray"
	"github.com/readeem/mixray/component/resolver"
	"github.com/readeem/mixray/constant"
	"github.com/readeem/mixray/constant/features"
	proxyprovider "github.com/readeem/mixray/constant/provider"
	mixdns "github.com/readeem/mixray/dns"
	"github.com/readeem/mixray/transport/sudoku/tsudoku/session"
)

func TestPrepareProbeECHAndEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name      string
		network   string
		transport map[string]any
		hosts     []string
		ech       []string
	}{
		{
			name: "WebSocket Host header", network: "ws",
			transport: map[string]any{"headers": map[string]any{"hOsT": "front.example"}},
			hosts:     []string{"proxy.example"}, ech: []string{"front.example"},
		},
		{
			name: "XHTTP download endpoint", network: "xhttp",
			transport: map[string]any{"download-settings": map[string]any{
				"server": "down.example", "ech-opts": map[string]any{"enable": true, "query-server-name": "ech.example"},
			}},
			hosts: []string{"proxy.example", "down.example"}, ech: []string{"proxy.example", "ech.example"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy := parseProbeProxy(t, map[string]any{
				"name": "node", "type": "vless", "server": "proxy.example", "port": 443,
				"uuid": "00000000-0000-4000-8000-000000000001", "network": tc.network, "tls": true,
				tc.network + "-opts": tc.transport, "ech-opts": map[string]any{"enable": true},
			})
			var hosts, ech []string
			_, err := adapter.PrepareProbe(proxy, probeMetadata(), nil, adapter.ProbeDNS{
				PrepareHost: func(host string) (bool, error) {
					hosts = append(hosts, host)
					return true, nil
				},
				PrepareECH: func(host string) error {
					ech = append(ech, host)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(hosts, tc.hosts) || !slices.Equal(ech, tc.ech) {
				t.Fatalf("prepared hosts %v and ECH %v, want %v and %v", hosts, ech, tc.hosts, tc.ech)
			}
		})
	}
}

func TestPrepareProbeNaiveAndSudokuV2(t *testing.T) {
	hop := parseProbeProxy(t, map[string]any{"name": "hop", "type": "socks5", "server": "hop.example", "port": 1080, "udp": true})
	proxies := map[string]constant.Proxy{hop.Name(): hop}
	clientKey, _ := session.GenerateKey()
	_, serverPub := session.GenerateKey()

	type probeCase struct {
		name      string
		skip      bool
		mapping   map[string]any
		network   constant.NetWork
		wantHosts []string
		wantECH   []string
	}
	cases := []probeCase{
		{
			name: "Naive QUIC with ECH over dialer-proxy",
			skip: features.NoNaive,
			mapping: map[string]any{
				"name": "naive-quic", "type": "naive", "server": "naive.example", "port": 443,
				"protocol": "quic", "sni": "sni.example", "dialer-proxy": hop.Name(),
				"ech-opts": map[string]any{"enable": true},
			},
			network:   constant.TCP,
			wantHosts: []string{"naive.example", "hop.example"},
			wantECH:   []string{"sni.example"},
		},
		{
			name: "Naive HTTPS with ECH over dialer-proxy",
			skip: features.NoNaive,
			mapping: map[string]any{
				"name": "naive-https", "type": "naive", "server": "naive.example", "port": 443,
				"protocol": "https", "dialer-proxy": hop.Name(),
				"ech-opts": map[string]any{"enable": true, "query-server-name": "ech.example"},
			},
			network:   constant.TCP,
			wantHosts: []string{"hop.example"},
			wantECH:   []string{"ech.example"},
		},
		{
			name: "Sudoku v2 force QUIC over dialer-proxy",
			mapping: map[string]any{
				"name": "sudoku-force", "type": "sudoku", "server": "sudoku.example", "port": 443,
				"key": clientKey, "server-key": serverPub, "udp-mode": "force", "dialer-proxy": hop.Name(),
			},
			network:   constant.TCP,
			wantHosts: []string{"sudoku.example", "hop.example"},
		},
		{
			name: "Sudoku v2 HTTP/3 httpmask force over dialer-proxy",
			mapping: map[string]any{
				"name": "sudoku-h3", "type": "sudoku", "server": "sudoku.example", "port": 443,
				"key": clientKey, "server-key": serverPub, "udp-mode": "force", "dialer-proxy": hop.Name(),
				"httpmask": map[string]any{"tls": true, "host": "mask.example"},
			},
			network:   constant.TCP,
			wantHosts: []string{"sudoku.example", "hop.example"},
		},
		{
			name: "Sudoku v2 udp-mode on TCP vs UDP over dialer-proxy",
			mapping: map[string]any{
				"name": "sudoku-on", "type": "sudoku", "server": "sudoku.example", "port": 443,
				"key": clientKey, "server-key": serverPub, "udp-mode": "on", "dialer-proxy": hop.Name(),
			},
			network:   constant.UDP,
			wantHosts: []string{"sudoku.example", "hop.example"},
		},
		{
			name: "Sudoku v2 udp-mode on TCP uses TCP hop",
			mapping: map[string]any{
				"name": "sudoku-on-tcp", "type": "sudoku", "server": "sudoku.example", "port": 443,
				"key": clientKey, "server-key": serverPub, "udp-mode": "on", "dialer-proxy": hop.Name(),
			},
			network:   constant.TCP,
			wantHosts: []string{"hop.example"},
		},
	}

	dnsResolver := probeResolver{addresses: map[string]netip.Addr{
		"naive.example":  netip.MustParseAddr("192.0.2.10"),
		"sudoku.example": netip.MustParseAddr("192.0.2.11"),
		"hop.example":    netip.MustParseAddr("192.0.2.12"),
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skip {
				t.Skip("disabled by build tag")
			}
			proxy := parseProbeProxy(t, tc.mapping)
			md := probeMetadata()
			md.NetWork = tc.network
			var hosts, ech []string
			_, err := adapter.PrepareProbe(proxy, md, proxies, adapter.ProbeDNS{
				Resolver: dnsResolver,
				PrepareHost: func(host string) (bool, error) {
					hosts = append(hosts, host)
					return true, nil
				},
				PrepareECH: func(host string) error {
					ech = append(ech, host)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(hosts, tc.wantHosts) || !slices.Equal(ech, tc.wantECH) {
				t.Fatalf("prepared hosts %v and ECH %v, want %v and %v", hosts, ech, tc.wantHosts, tc.wantECH)
			}
		})
	}
}

func TestPrepareProbeAllowsGroupAndProviderNodeWithSameName(t *testing.T) {
	requests := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Host
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(server.Close)
	address := server.Listener.Addr().(*net.TCPAddr)
	node := parseProbeProxy(t, map[string]any{"name": "US", "type": "http", "server": address.IP.String(), "port": address.Port})
	group, err := outboundgroup.NewSelector(outboundgroup.GroupCommonOption{Name: "US"}, outboundgroup.SelectorOption{}, node, probeProvider(t, node))
	if err != nil {
		t.Fatal(err)
	}
	dial, err := adapter.PrepareProbe(adapter.NewProxy(group), probeMetadata(), nil, adapter.ProbeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(t.Context())
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatal("wanted the HTTP proxy's CONNECT error")
	}
	select {
	case got := <-requests:
		if got != "target.example:443" {
			t.Fatalf("CONNECT target = %q", got)
		}
	default:
		t.Fatal("the selected provider node was never dialed")
	}
}

func TestPrepareProbeSelectsUDPHopUsingResolvedPeer(t *testing.T) {
	connections := make(chan string, 2)
	first := probeSOCKSServer(t, "first.example", connections)
	second := probeSOCKSServer(t, "second.example", connections)
	balance, err := outboundgroup.NewLoadBalance(outboundgroup.GroupCommonOption{Name: "hop"},
		outboundgroup.LoadBalanceOption{Strategy: "consistent-hashing"}, first, probeProvider(t, first, second))
	if err != nil {
		t.Fatal(err)
	}
	group := adapter.NewProxy(balance)
	host := "quic.example"
	byHostname := balance.Unwrap(&constant.Metadata{Host: host, DstPort: 443}, false)
	var ip netip.Addr
	var byIP constant.Proxy
	for i := 1; i < 255; i++ {
		candidate := netip.MustParseAddr("192.0.2." + strconv.Itoa(i))
		member := balance.Unwrap(&constant.Metadata{NetWork: constant.UDP, DstIP: candidate, DstPort: 443}, false)
		if member != byHostname {
			ip, byIP = candidate, member
			break
		}
	}
	if byIP == nil {
		t.Fatal("could not find an address that selects a different hop")
	}

	mapping := map[string]any{
		"name": "quic", "type": "hysteria2", "server": host, "port": 443, "password": "test", "dialer-proxy": group.Name(),
	}
	node := parseProbeProxy(t, mapping)
	originalEngine := xray.Engine()
	xray.SetEngine(constant.EngineXray)
	t.Cleanup(func() { xray.SetEngine(originalEngine) })
	xray.PrepareBatches(false)([]xray.ParsedProxy{{Proxy: node, Mapping: mapping}})
	t.Cleanup(func() { xray.RetireProxy(node) })

	var hosts []string
	loopback := netip.MustParseAddr("127.0.0.1")
	dial, err := adapter.PrepareProbe(node, probeMetadata(), map[string]constant.Proxy{group.Name(): group}, adapter.ProbeDNS{
		Resolver: probeResolver{addresses: map[string]netip.Addr{
			host: ip, "first.example": loopback, "second.example": loopback,
		}},
		PrepareHost: func(host string) (bool, error) {
			hosts = append(hosts, host)
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hopHost, _, err := net.SplitHostPort(byIP.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(hosts, []string{host, hopHost}) {
		t.Fatalf("prepared %v, want the QUIC peer and hop %v", hosts, hopHost)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		conn, err := dial(ctx)
		if conn != nil {
			conn.Close()
		}
		finished <- err
	}()
	select {
	case got := <-connections:
		cancel()
		<-finished
		if got != hopHost {
			t.Fatalf("UDP socket used hop %s, want %s", got, hopHost)
		}
	case <-ctx.Done():
		t.Fatalf("no SOCKS handshake through the selected hop, dial returned %v", <-finished)
	}
}

func probeSOCKSServer(t *testing.T, name string, connections chan<- string) constant.Proxy {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return
		}
		var greeting [3]byte
		if _, err := io.ReadFull(conn, greeting[:]); err == nil && greeting == [3]byte{5, 1, 0} {
			connections <- name
		}
	}()
	return parseProbeProxy(t, map[string]any{
		"name": name, "type": "socks5", "server": name, "port": listener.Addr().(*net.TCPAddr).Port, "udp": true,
	})
}

func TestProbePreservesRegisteredTailscaleDNS(t *testing.T) {
	home := constant.Path.HomeDir()
	temp := t.TempDir()
	constant.SetHomeDir(temp)
	t.Cleanup(func() { constant.SetHomeDir(home) })
	if err := os.WriteFile(filepath.Join(temp, "invalid-state"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	node := parseProbeProxy(t, map[string]any{"name": "tailnet", "type": "tailscale", "state-dir": "invalid-state"})
	t.Cleanup(mixdns.RegisterTailscaleDnsClient(node.Name(), probeDNSClient{}))

	dial, err := adapter.PrepareProbe(node, probeMetadata(), nil, adapter.ProbeDNS{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(t.Context())
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatal("expected Tailscale startup to fail because its state directory is a file")
	}
	r := mixdns.NewResolver(mixdns.Config{Main: []mixdns.NameServer{{Net: "tailscale", Addr: node.Name()}}})
	query := new(dns.Msg).SetQuestion("tailnet.example.", dns.TypeTXT)
	got, err := r.ExchangeContext(t.Context(), query)
	if err != nil || len(got.Answer) != 1 {
		t.Fatalf("live Tailscale resolver returned %v, %v", got, err)
	}
}

func parseProbeProxy(t *testing.T, mapping map[string]any) constant.Proxy {
	t.Helper()
	proxy, err := adapter.ParseProxy(mapping)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close() })
	return proxy
}

func probeMetadata() *constant.Metadata {
	return &constant.Metadata{Type: constant.INNER, Host: "target.example", DstPort: 443}
}

func probeProvider(t *testing.T, proxies ...constant.Proxy) []proxyprovider.ProxyProvider {
	t.Helper()
	check := provider.NewHealthCheck(proxies, "", 0, 0, false, nil)
	p, err := provider.NewCompatibleProvider("nodes", proxies, check)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return []proxyprovider.ProxyProvider{p}
}

type probeResolver struct {
	resolver.Resolver
	addresses map[string]netip.Addr
}

func (r probeResolver) Invalid() bool { return true }
func (r probeResolver) LookupIP(_ context.Context, host string) ([]netip.Addr, error) {
	if ip, ok := r.addresses[host]; ok {
		return []netip.Addr{ip}, nil
	}
	return nil, resolver.ErrIPNotFound
}
func (r probeResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.LookupIP(ctx, host)
}

type probeDNSClient struct{}

func (probeDNSClient) Address() string  { return "test" }
func (probeDNSClient) ResetConnection() {}
func (probeDNSClient) ExchangeContext(_ context.Context, query *dns.Msg) (*dns.Msg, error) {
	reply := new(dns.Msg).SetReply(query)
	reply.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{"live"}}}
	return reply, nil
}
