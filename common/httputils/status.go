package httputils

import (
	"fmt"
	"net/http"
)

type StatusError struct {
	Code    int
	Message string
	Connect bool
}

func (e StatusError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("HTTP %d", e.Code)
}

func (e StatusError) HTTPStatus() (int, string) {
	if e.Connect {
		switch e.Code {
		case http.StatusProxyAuthRequired:
			return e.Code, "proxy authentication required"
		case http.StatusMethodNotAllowed:
			return e.Code, "proxy CONNECT not allowed"
		}
	}
	return e.Code, ""
}
