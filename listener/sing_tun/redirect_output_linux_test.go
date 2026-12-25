//go:build linux

package sing_tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/readeem/mixray/common/utils"
	"github.com/readeem/mixray/constant"
	"github.com/readeem/mixray/constant/provider"
	"github.com/readeem/mixray/listener/config"

	"github.com/metacubex/nftables"
	tun "github.com/metacubex/sing-tun"
)

type echoTunnel struct {
	constant.Tunnel
}

func (e *echoTunnel) Providers() map[string]provider.ProxyProvider               { return nil }
func (e *echoTunnel) RuleProviders() map[string]provider.RuleProvider            { return nil }
func (e *echoTunnel) RuleUpdateCallback() *utils.Callback[provider.RuleProvider] { return nil }

func (e *echoTunnel) HandleTCPConn(conn net.Conn, metadata *constant.Metadata) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return
	}
	_, _ = fmt.Fprintf(conn, "%s:%s:%d", metadata.Type.String(), metadata.DstIP.String(), metadata.DstPort)
}

func TestAutoRedirectOutputOnlyAllowsForwardedTCPUnderInputDrop(t *testing.T) {
	switch os.Getenv("MIXRAY_OUTPUT_REDIRECT_TEST") {
	case "container":
		target := os.Getenv("MIXRAY_OUTPUT_REDIRECT_TARGET")
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp4", target)
		if err != nil {
			t.Fatalf("dial %s from container: %v", target, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("?")); err != nil {
			t.Fatalf("write from container dial: %v", err)
		}
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read from container dial: %v", err)
		}
		fmt.Print(string(got))
		return

	case "host":
		if !tun.WithGVisor {
			t.Skip("gVisor stack is required")
		}
		tunnel := &echoTunnel{}
		listener, err := New(config.Tun{
			Enable:                 true,
			Device:                 "mixtest0",
			Stack:                  constant.TunGvisor,
			DNSMode:                tun.DNSModeDisabled,
			AutoRoute:              true,
			AutoDetectInterface:    false,
			AutoRedirect:           true,
			AutoRedirectOutputOnly: true,
			GSO:                    true,
			Inet4Address:           []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
			Inet6Address:           []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
			RouteExcludeAddress: []netip.Prefix{
				netip.MustParsePrefix("127.0.0.0/8"),
				netip.MustParsePrefix("172.16.0.0/12"),
				netip.MustParsePrefix("192.0.2.0/24"),
				netip.MustParsePrefix("::1/128"),
				netip.MustParsePrefix("fc00::/7"),
			},
		}, tunnel)
		if err != nil {
			t.Fatalf("start TUN listener: %v", err)
		}
		closed := false
		t.Cleanup(func() {
			if !closed {
				_ = listener.Close()
			}
		})

		// Verify nftables has only table inet mihomo chain output (no prerouting).
		nft, err := nftables.New()
		if err != nil {
			t.Fatalf("open nftables: %v", err)
		}
		defer nft.CloseLasting()
		chains, err := nft.ListChainsOfTableFamily(nftables.TableFamilyINet)
		if err != nil {
			t.Fatalf("list inet chains: %v", err)
		}
		var mihomoChains []string
		for _, ch := range chains {
			if ch.Table.Name == "mihomo" {
				mihomoChains = append(mihomoChains, ch.Name)
			}
		}
		if len(mihomoChains) != 1 || mihomoChains[0] != "output" {
			t.Fatalf("table inet mihomo chains = %v, want [output]", mihomoChains)
		}

		// Verify output redirect listeners bind strictly to loopback.
		or, ok := listener.autoRedirect.(*outputRedirect)
		if !ok {
			t.Fatalf("autoRedirect type = %T, want *outputRedirect", listener.autoRedirect)
		}
		if len(or.listeners) != 2 {
			t.Fatalf("listener count = %d, want 2 (ipv4 + ipv6)", len(or.listeners))
		}
		var listenerAddrs []string
		for _, l := range or.listeners {
			addr := l.listener.Addr().(*net.TCPAddr)
			if !addr.IP.IsLoopback() {
				t.Fatalf("redirect listener bound to non-loopback address %s", addr)
			}
			listenerAddrs = append(listenerAddrs, addr.String())
		}

		// Direct connections to the loopback redirect port must be rejected without reaching the tunnel.
		for _, addr := range listenerAddrs {
			conn, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp", addr)
			if err != nil {
				continue
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, readErr := io.ReadAll(conn)
			_ = conn.Close()
			if errors.Is(readErr, os.ErrDeadlineExceeded) {
				t.Fatalf("direct dial %s stalled instead of closing", addr)
			}
			if len(got) != 0 {
				t.Fatalf("direct dial %s reached tunnel: %q", addr, string(got))
			}
		}

		// Host IPv4, IPv6, and MPTCP dials must hit chain output -> C.REDIR.
		for _, tc := range []struct {
			network string
			target  string
			mptcp   bool
			want    string
		}{
			{"tcp4", "198.51.100.1:443", false, "Redir:198.51.100.1:443"},
			{"tcp4", "198.51.100.1:443", true, "Redir:198.51.100.1:443"},
			{"tcp6", "[2001:db8::1]:443", false, "Redir:2001:db8::1:443"},
		} {
			dialer := net.Dialer{Timeout: 5 * time.Second}
			dialer.SetMultipathTCP(tc.mptcp)
			conn, err := dialer.Dial(tc.network, tc.target)
			if err != nil {
				t.Fatalf("host dial %s (mptcp=%v): %v", tc.target, tc.mptcp, err)
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write([]byte("?")); err != nil {
				_ = conn.Close()
				t.Fatalf("host write %s (mptcp=%v): %v", tc.target, tc.mptcp, err)
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err != nil {
				t.Fatalf("host read %s (mptcp=%v): %v", tc.target, tc.mptcp, err)
			}
			if string(got) != tc.want {
				t.Fatalf("host %s (mptcp=%v) = %q, want %q", tc.target, tc.mptcp, string(got), tc.want)
			}
		}

		// Forwarded container TCP under host INPUT DROP must reach TUN (gVisor) -> C.TUN.
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "ip", "netns", "exec", "container", binary, "-test.run=^TestAutoRedirectOutputOnlyAllowsForwardedTCPUnderInputDrop$")
		cmd.Env = append(os.Environ(),
			"MIXRAY_OUTPUT_REDIRECT_TEST=container",
			"MIXRAY_OUTPUT_REDIRECT_TARGET=198.51.100.1:443",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("container dial failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "Tun:198.51.100.1:443") {
			t.Fatalf("container dial output = %q, want Tun:198.51.100.1:443", string(out))
		}

		// Close must delete table inet mihomo and close loopback listeners.
		if err := listener.Close(); err != nil {
			t.Fatalf("close listener: %v", err)
		}
		closed = true
		chains, err = nft.ListChainsOfTableFamily(nftables.TableFamilyINet)
		if err != nil {
			t.Fatalf("list inet chains after close: %v", err)
		}
		for _, ch := range chains {
			if ch.Table.Name == "mihomo" {
				t.Fatalf("table inet mihomo still has chain %q after Close", ch.Name)
			}
		}
		for _, addr := range listenerAddrs {
			if conn, err := (&net.Dialer{Timeout: time.Second}).Dial("tcp", addr); err == nil {
				_ = conn.Close()
				t.Fatalf("redirect listener %s still accepting after Close", addr)
			}
		}
		return
	}

	if !tun.WithGVisor {
		t.Skip("gVisor stack is required")
	}
	for _, tool := range []string{"unshare", "ip", "mount", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("network namespace test needs " + tool)
		}
	}
	if err := exec.Command("unshare", "--user", "--map-root-user", "--net", "true").Run(); err != nil {
		t.Skip("unprivileged network namespaces are unavailable")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--mount", "--net", "sh", "-eu", "-c", `
mount --make-rprivate /
mount -t tmpfs tmpfs /run
ip link set lo up
ip link add uplink0 type dummy
ip addr add 192.0.2.2/24 dev uplink0
ip -6 addr add 2001:db8:ffff::2/64 dev uplink0
ip link set uplink0 up
ip route add default dev uplink0
ip -6 route add default dev uplink0
ip netns add container
ip link add br0 type veth peer name eth0
ip link set eth0 netns container
ip addr add 172.22.0.1/24 dev br0
ip link set br0 up
ip -n container link set lo up
ip -n container addr add 172.22.0.2/24 dev eth0
ip -n container link set eth0 up
ip -n container route add default via 172.22.0.1
nft -f - <<'EOF'
table inet firewall {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 172.22.0.0/24 oifname != "br0" masquerade
  }
}
EOF
exec "$1" -test.v -test.run='^TestAutoRedirectOutputOnlyAllowsForwardedTCPUnderInputDrop$'
`, "output-redirect-test", binary)
	cmd.Env = append(os.Environ(), "MIXRAY_OUTPUT_REDIRECT_TEST=host")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated output-redirect test failed: %v\n%s", err, output)
	}
}

func TestAutoRedirectOutputOnlyRejectsIncompatibleOptions(t *testing.T) {
	base := func() config.Tun {
		return config.Tun{
			Enable:                 true,
			Device:                 "mixtest1",
			Stack:                  constant.TunGvisor,
			DNSMode:                tun.DNSModeDisabled,
			AutoRoute:              true,
			AutoRedirect:           true,
			AutoRedirectOutputOnly: true,
			Inet4Address:           []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
		}
	}

	cases := []struct {
		name    string
		env     map[string]string
		mutate  func(*config.Tun)
		wantErr string
	}{
		{
			name:    "disable nftables",
			env:     map[string]string{"DISABLE_NFTABLES": "true"},
			wantErr: "requires nftables",
		},
		{
			name: "loopback address",
			mutate: func(c *config.Tun) {
				c.LoopbackAddress = []netip.Addr{netip.MustParseAddr("198.18.0.2")}
			},
			wantErr: "loopback-address",
		},
		{
			name: "exclude lo",
			mutate: func(c *config.Tun) {
				c.ExcludeInterface = []string{"lo"}
			},
			wantErr: "cannot exclude `lo`",
		},
		{
			name: "include interface without lo",
			mutate: func(c *config.Tun) {
				c.IncludeInterface = []string{"eth0"}
			},
			wantErr: "cannot exclude `lo`",
		},
		{
			name: "route address set",
			mutate: func(c *config.Tun) {
				c.RouteAddressSet = []string{"geoip-cn"}
			},
			wantErr: "route-address-set",
		},
		{
			name: "route exclude address set",
			mutate: func(c *config.Tun) {
				c.RouteExcludeAddressSet = []string{"geoip-cn"}
			},
			wantErr: "route-exclude-address-set",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg := base()
			if tc.mutate != nil {
				tc.mutate(&cfg)
			}
			l, err := New(cfg, &echoTunnel{})
			if err == nil {
				_ = l.Close()
				t.Fatalf("New(%s) succeeded, want error containing %q", tc.name, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("New(%s) error = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
			}
		})
	}
}
