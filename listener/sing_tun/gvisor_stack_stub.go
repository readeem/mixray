//go:build !with_gvisor

package sing_tun

import tun "github.com/metacubex/sing-tun"

func newTunStack(name string, options tun.StackOptions) (tun.Stack, error) {
	return tun.NewStack(name, options)
}
