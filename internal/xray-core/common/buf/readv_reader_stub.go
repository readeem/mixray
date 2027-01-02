//go:build openbsd

package buf

import (
	"io"
	"syscall"

	"github.com/readeem/mixray/internal/xray-core/app/stats"
)

func useReadV() bool {
	return false
}

func NewReadVReader(reader io.Reader, rawConn syscall.RawConn, counter stats.Counter) Reader {
	panic("not implemented")
}
