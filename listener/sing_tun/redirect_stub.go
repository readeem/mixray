//go:build !linux

package sing_tun

import (
	"context"
	"errors"

	tun "github.com/metacubex/sing-tun"
	"github.com/metacubex/sing/common/logger"
)

const supportRedirect = false

func newOutputRedirect(
	context.Context,
	*tun.Options,
	tun.Handler,
	logger.Logger,
	string,
) (tun.AutoRedirect, error) {
	return nil, errors.New("auto-redirect-output-only is only supported on linux")
}
