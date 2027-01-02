package config

import (
	"net/netip"
	"testing"

	P "github.com/readeem/mixray/constant/provider"
)

func parseTunAndDNS(t *testing.T, yamlCfg []byte) (*DNS, *General) {
	t.Helper()
	rawCfg, err := UnmarshalRawConfig(yamlCfg)
	if err != nil {
		t.Fatal(err)
	}
	general, err := parseGeneral(rawCfg)
	if err != nil {
		t.Fatal(err)
	}
	parseIPV6(rawCfg)
	dnsCfg, err := parseDNS(rawCfg, map[string]P.RuleProvider{})
	if err != nil {
		t.Fatal(err)
	}
	if err := parseTun(rawCfg.Tun, dnsCfg, general); err != nil {
		t.Fatal(err)
	}
	return dnsCfg, general
}

func TestParseTunConfigIsStableAcrossHostIPv6Drift(t *testing.T) {
	originalVerify := verifyIP6
	t.Cleanup(func() { verifyIP6 = originalVerify })

	hostHasIPv6 := false
	verifyIP6 = func() bool { return hostHasIPv6 }

	yamlCfg := []byte("ipv6: true\ntun:\n  enable: true\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range6: fdfe:dcba:9876::/112\n")

	beforeDNS, beforeGeneral := parseTunAndDNS(t, yamlCfg)

	hostHasIPv6 = true
	afterDNS, afterGeneral := parseTunAndDNS(t, yamlCfg)

	beforeTun := beforeGeneral.Tun
	afterTun := afterGeneral.Tun
	beforeTun.Sort()
	afterTun.Sort()
	if !beforeTun.Equal(afterTun) {
		t.Fatalf("parsed TUN config drifted when host IPv6 changed: before=%v after=%v", beforeTun.Inet6Address, afterTun.Inet6Address)
	}
	if len(beforeTun.Inet6Address) == 0 {
		t.Fatal("default TUN inet6-address was cleared when ipv6: true")
	}

	if beforeDNS.FakeIPRange6.IsValid() {
		t.Fatalf("DNS FakeIPRange6 should remain disabled when host lacks IPv6, got %v", beforeDNS.FakeIPRange6)
	}
	if !afterDNS.FakeIPRange6.IsValid() {
		t.Fatal("DNS FakeIPRange6 should be enabled when host has IPv6")
	}

	_, disabledGeneral := parseTunAndDNS(t, []byte("ipv6: false\ntun:\n  enable: true\n"))
	if len(disabledGeneral.Tun.Inet6Address) != 0 {
		t.Fatalf("ipv6: false should clear TUN inet6-address, got %v", disabledGeneral.Tun.Inet6Address)
	}

	_, explicitGeneral := parseTunAndDNS(t, []byte("ipv6: true\ntun:\n  enable: true\n  inet6-address:\n    - fd00::1/126\n"))
	wantPrefix := netip.MustParsePrefix("fd00::1/126")
	if len(explicitGeneral.Tun.Inet6Address) != 1 || explicitGeneral.Tun.Inet6Address[0] != wantPrefix {
		t.Fatalf("explicit TUN inet6-address = %v, want [%v]", explicitGeneral.Tun.Inet6Address, wantPrefix)
	}
}
