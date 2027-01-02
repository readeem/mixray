package iface

import (
	"net"
	"net/netip"
	"os"
	"strconv"
)

func VerifyIP6() bool {
	if skip, _ := strconv.ParseBool(os.Getenv("SKIP_SYSTEM_IPV6_CHECK")); skip {
		return true
	}
	iAddrs, err := net.InterfaceAddrs()
	if err != nil {
		// Calling net.InterfaceAddrs fails on Android SDK 30 (golang/go#40569).
		return true
	}
	for _, addr := range iAddrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			if ip := prefix.Addr().Unmap(); ip.Is6() && ip.IsGlobalUnicast() {
				return true
			}
		}
	}
	return false
}
