package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/readeem/mixray/component/trie"
	C "github.com/readeem/mixray/constant"

	D "github.com/miekg/dns"
)

type recordingDNSClient struct {
	addr   string
	resets atomic.Int32
}

func (c *recordingDNSClient) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	return handleMsgWithEmptyAnswer(m), nil
}

func (c *recordingDNSClient) Address() string {
	return c.addr
}

func (c *recordingDNSClient) ResetConnection() {
	c.resets.Add(1)
}

type suffixMatcher string

func (m suffixMatcher) MatchDomain(domain string) bool {
	return domain == string(m) || strings.HasSuffix(domain, "."+string(m))
}

var _ C.DomainMatcher = suffixMatcher("")

func TestResolverResetConnectionWalksPoliciesAndDeduplicates(t *testing.T) {
	mainClient := &recordingDNSClient{addr: "main"}
	fallbackClient := &recordingDNSClient{addr: "fallback"}
	defaultClient := &recordingDNSClient{addr: "default"}
	sharedClient := &recordingDNSClient{addr: "shared"}
	trieClient := &recordingDNSClient{addr: "trie"}
	matcherClient := &recordingDNSClient{addr: "matcher"}
	proxyMainClient := &recordingDNSClient{addr: "proxy-main"}
	proxyTrieClient := &recordingDNSClient{addr: "proxy-trie"}
	proxyMatcherClient := &recordingDNSClient{addr: "proxy-matcher"}
	directClient := &recordingDNSClient{addr: "direct"}

	mainTrie := trie.New[[]dnsClient]()
	if err := mainTrie.Insert("+.shared.test", []dnsClient{sharedClient}); err != nil {
		t.Fatal(err)
	}
	if err := mainTrie.Insert("trie.test", []dnsClient{
		wrapClientWithDisableTypes(trieClient, map[string]string{"disable-ipv6": "true"}),
	}); err != nil {
		t.Fatal(err)
	}
	if err := mainTrie.Insert("trie-ecs.test", []dnsClient{
		wrapClientWithEdns0Subnet(trieClient, map[string]string{"ecs": "192.0.2.0/24"}),
	}); err != nil {
		t.Fatal(err)
	}
	mainTrie.Optimize()

	proxyTrie := trie.New[[]dnsClient]()
	if err := proxyTrie.Insert("proxy-trie.test", []dnsClient{proxyTrieClient, sharedClient}); err != nil {
		t.Fatal(err)
	}
	proxyTrie.Optimize()

	mainPolicies := []dnsPolicy{
		domainTriePolicy{mainTrie},
		domainMatcherPolicy{
			matcher:    suffixMatcher("matcher.test"),
			dnsClients: []dnsClient{matcherClient, sharedClient},
		},
	}

	r := &Resolver{
		main:            []dnsClient{mainClient, sharedClient},
		fallback:        []dnsClient{fallbackClient, sharedClient},
		policy:          mainPolicies,
		defaultResolver: &Resolver{main: []dnsClient{defaultClient, sharedClient}},
	}
	rs := Resolvers{
		Resolver: r,
		ProxyResolver: &Resolver{
			main: []dnsClient{proxyMainClient, sharedClient},
			policy: []dnsPolicy{
				domainTriePolicy{proxyTrie},
				domainMatcherPolicy{
					matcher:    suffixMatcher("proxy-matcher.test"),
					dnsClients: []dnsClient{proxyMatcherClient, sharedClient},
				},
			},
		},
		DirectResolver: &Resolver{
			main:   []dnsClient{directClient, sharedClient},
			policy: mainPolicies,
		},
	}

	rs.ResetConnection()

	for _, c := range []*recordingDNSClient{
		mainClient,
		fallbackClient,
		defaultClient,
		sharedClient,
		trieClient,
		matcherClient,
		proxyMainClient,
		proxyTrieClient,
		proxyMatcherClient,
		directClient,
	} {
		if got := c.resets.Load(); got != 1 {
			t.Errorf("client %q ResetConnection count = %d, want 1", c.addr, got)
		}
	}

	// Nil resolver and empty policy must not panic.
	var nilResolver *Resolver
	nilResolver.ResetConnection()
	(&Resolver{policy: []dnsPolicy{nil, domainTriePolicy{}}}).ResetConnection()
}

type dotTestServer struct {
	addr        string
	accepted    atomic.Int32
	firstClosed chan struct{}
	close       func()
}

func startDoTTestServer(t *testing.T, cert tls.Certificate, ip netip.Addr) *dotTestServer {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &dotTestServer{
		addr:        ln.Addr().String(),
		firstClosed: make(chan struct{}),
		close:       func() { _ = ln.Close() },
	}
	t.Cleanup(srv.close)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connNum := srv.accepted.Add(1)
			go func(c net.Conn, num int32) {
				defer func() {
					_ = c.Close()
					if num == 1 {
						close(srv.firstClosed)
					}
				}()
				for {
					var lenBuf [2]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					reqBuf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
					if _, err := io.ReadFull(c, reqBuf); err != nil {
						return
					}
					req := new(D.Msg)
					if err := req.Unpack(reqBuf); err != nil {
						return
					}
					resp := new(D.Msg)
					resp.SetReply(req)
					if len(req.Question) > 0 && req.Question[0].Qtype == D.TypeA {
						resp.Answer = append(resp.Answer, &D.A{
							Hdr: D.RR_Header{
								Name:   req.Question[0].Name,
								Rrtype: D.TypeA,
								Class:  D.ClassINET,
								Ttl:    60,
							},
							A: net.IP(ip.AsSlice()),
						})
					}
					raw, err := resp.Pack()
					if err != nil {
						return
					}
					var respLen [2]byte
					binary.BigEndian.PutUint16(respLen[:], uint16(len(raw)))
					if _, err := c.Write(respLen[:]); err != nil {
						return
					}
					if _, err := c.Write(raw); err != nil {
						return
					}
				}
			}(conn, connNum)
		}
	}()
	return srv
}

func testSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestResolverPolicyClientDoTResetAndReconnect(t *testing.T) {
	cert := testSelfSignedCert(t)
	trieIP := netip.MustParseAddr("192.0.2.10")
	matcherIP := netip.MustParseAddr("192.0.2.20")
	proxyPolicyIP := netip.MustParseAddr("192.0.2.30")

	trieSrv := startDoTTestServer(t, cert, trieIP)
	matcherSrv := startDoTTestServer(t, cert, matcherIP)
	proxyPolicySrv := startDoTTestServer(t, cert, proxyPolicyIP)

	rs := NewResolver(Config{
		Main: []NameServer{{Net: "rcode", Addr: "refused"}},
		Policy: []Policy{
			{
				Domain: "+.trie.test",
				NameServers: []NameServer{{
					Net:  "tls",
					Addr: trieSrv.addr,
					Params: map[string]string{
						"skip-cert-verify": "true",
						"disable-ipv6":     "true",
					},
				}},
			},
			{
				Matcher: suffixMatcher("matcher.test"),
				NameServers: []NameServer{{
					Net:    "tls",
					Addr:   matcherSrv.addr,
					Params: map[string]string{"skip-cert-verify": "true"},
				}},
			},
		},
		ProxyServer: []NameServer{{Net: "rcode", Addr: "refused"}},
		ProxyServerPolicy: []Policy{
			{
				Domain: "proxy-policy.test",
				NameServers: []NameServer{{
					Net:    "tls",
					Addr:   proxyPolicySrv.addr,
					Params: map[string]string{"skip-cert-verify": "true"},
				}},
			},
		},
	})
	t.Cleanup(rs.ResetConnection)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	lookup := func(r *Resolver, host string, want netip.Addr) {
		t.Helper()
		ips, err := r.LookupIPv4(ctx, host)
		if err != nil {
			t.Fatalf("LookupIPv4(%q): %v", host, err)
		}
		if len(ips) != 1 || ips[0] != want {
			t.Fatalf("LookupIPv4(%q) = %v, want [%v]", host, ips, want)
		}
	}

	// First round opens one pooled DoT connection per policy server.
	lookup(rs.Resolver, "a.trie.test", trieIP)
	lookup(rs.Resolver, "a.matcher.test", matcherIP)
	lookup(rs.ProxyResolver, "proxy-policy.test", proxyPolicyIP)

	// Clearing cache without ResetConnection reuses the existing DoT connections.
	rs.ClearCache()
	lookup(rs.Resolver, "b.trie.test", trieIP)
	lookup(rs.Resolver, "b.matcher.test", matcherIP)
	lookup(rs.ProxyResolver, "proxy-policy.test", proxyPolicyIP)

	for name, srv := range map[string]*dotTestServer{
		"trie":         trieSrv,
		"matcher":      matcherSrv,
		"proxy-policy": proxyPolicySrv,
	} {
		if got := srv.accepted.Load(); got != 1 {
			t.Fatalf("%s server accepted %d connections before reset, want 1", name, got)
		}
	}

	// ResetConnection must close every pooled policy DoT connection.
	rs.ResetConnection()
	rs.ClearCache()

	for name, srv := range map[string]*dotTestServer{
		"trie":         trieSrv,
		"matcher":      matcherSrv,
		"proxy-policy": proxyPolicySrv,
	} {
		select {
		case <-srv.firstClosed:
		case <-ctx.Done():
			t.Fatalf("%s policy DoT connection was not closed by ResetConnection", name)
		}
	}

	// Subsequent lookups reconnect cleanly on fresh TLS connections.
	lookup(rs.Resolver, "c.trie.test", trieIP)
	lookup(rs.Resolver, "c.matcher.test", matcherIP)
	lookup(rs.ProxyResolver, "proxy-policy.test", proxyPolicyIP)

	for name, srv := range map[string]*dotTestServer{
		"trie":         trieSrv,
		"matcher":      matcherSrv,
		"proxy-policy": proxyPolicySrv,
	} {
		if got := srv.accepted.Load(); got != 2 {
			t.Fatalf("%s server accepted %d connections after reconnect, want 2", name, got)
		}
	}
}
