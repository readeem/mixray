package dialer

import (
	"errors"
)

const InvalidInterfaceName = "<invalid>"

var (
	ErrorNoIpAddress           = errors.New("no ip address")
	ErrorInvalidedNetworkStack = errors.New("invalided network stack")
	ErrNoDefaultInterface      = errors.New("no default network interface")
)
