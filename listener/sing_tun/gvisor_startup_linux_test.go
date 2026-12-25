//go:build linux

package sing_tun

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/readeem/mixray/constant"
	"github.com/readeem/mixray/listener/config"

	tun "github.com/metacubex/sing-tun"
)

func TestGVisorStartupSynchronizationUnderArrivingTraffic(t *testing.T) {
	switch os.Getenv("MIXRAY_GVISOR_STARTUP_TEST") {
	case "flood":
		target := os.Getenv("MIXRAY_GVISOR_STARTUP_TARGET")
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		for range 4 {
			go func() {
				for ctx.Err() == nil {
					conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(ctx, "tcp4", target)
					if err != nil {
						continue
					}
					_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
					_, _ = conn.Write([]byte("?"))
					_, _ = io.ReadAll(conn)
					_ = conn.Close()
				}
			}()
		}
		fmt.Println("READY")
		for {
			if ctx.Err() != nil {
				t.Fatalf("no container connection succeeded through gVisor TUN: %v", ctx.Err())
			}
			conn, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "tcp4", target)
			if err != nil {
				continue
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write([]byte("?")); err != nil {
				_ = conn.Close()
				continue
			}
			got, err := io.ReadAll(conn)
			_ = conn.Close()
			if err == nil && strings.Contains(string(got), "Tun:198.51.100.1:443") {
				fmt.Print(string(got))
				return
			}
		}

	case "host":
		if !tun.WithGVisor {
			t.Skip("gVisor stack is required")
		}
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		floodCtx, cancelFlood := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancelFlood()
		floodCmd := exec.CommandContext(floodCtx, "ip", "netns", "exec", "container", binary, "-test.run=^TestGVisorStartupSynchronizationUnderArrivingTraffic$")
		floodCmd.Env = append(os.Environ(),
			"MIXRAY_GVISOR_STARTUP_TEST=flood",
			"MIXRAY_GVISOR_STARTUP_TARGET=198.51.100.1:443",
		)
		var floodErr strings.Builder
		floodStdout, err := floodCmd.StdoutPipe()
		if err != nil {
			t.Fatalf("pipe container flood stdout: %v", err)
		}
		floodCmd.Stderr = &floodErr
		if err := floodCmd.Start(); err != nil {
			t.Fatalf("start container flood: %v", err)
		}
		reader := bufio.NewReader(floodStdout)
		readyLine, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(readyLine) != "READY" {
			cancelFlood()
			_ = floodCmd.Wait()
			t.Fatalf("container flood did not signal READY (%q, %v)\n%s", readyLine, err, floodErr.String())
		}

		listener, err := New(config.Tun{
			Enable:              true,
			Device:              "mixstart0",
			Stack:               constant.TunGvisor,
			DNSMode:             tun.DNSModeDisabled,
			AutoRoute:           true,
			AutoDetectInterface: false,
			GSO:                 true,
			Inet4Address:        []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")},
			RouteExcludeAddress: []netip.Prefix{
				netip.MustParsePrefix("127.0.0.0/8"),
				netip.MustParsePrefix("172.16.0.0/12"),
				netip.MustParsePrefix("192.0.2.0/24"),
			},
		}, &echoTunnel{})
		if err != nil {
			cancelFlood()
			_ = floodCmd.Wait()
			t.Fatalf("start TUN listener: %v", err)
		}
		defer func() {
			if err := listener.Close(); err != nil {
				t.Errorf("close listener: %v", err)
			}
		}()

		restOut, readErr := io.ReadAll(reader)
		if err := floodCmd.Wait(); err != nil {
			t.Fatalf("container traffic failed: %v\nstdout=%s\nstderr=%s", err, string(restOut), floodErr.String())
		}
		if readErr != nil {
			t.Fatalf("read container output: %v", readErr)
		}
		if !strings.Contains(string(restOut), "Tun:198.51.100.1:443") {
			t.Fatalf("container output = %q, want Tun:198.51.100.1:443", string(restOut))
		}
		return
	}

	if !tun.WithGVisor {
		t.Skip("gVisor stack is required")
	}
	for _, tool := range []string{"unshare", "ip", "mount"} {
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
ip link set uplink0 up
ip route add default dev uplink0
ip netns add container
ip link add br0 type veth peer name eth0
ip link set eth0 netns container
ip addr add 172.22.0.1/24 dev br0
ip link set br0 up
ip -n container link set lo up
ip -n container addr add 172.22.0.2/24 dev eth0
ip -n container link set eth0 up
ip -n container route add default via 172.22.0.1
exec "$1" -test.v -test.run='^TestGVisorStartupSynchronizationUnderArrivingTraffic$'
`, "gvisor-startup-test", binary)
	cmd.Env = append(os.Environ(), "MIXRAY_GVISOR_STARTUP_TEST=host")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated gVisor startup test failed: %v\n%s", err, output)
	}
}
