package veee

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"
)

const healthTimeout = 2 * time.Second

type DialFunc func(context.Context, string, string) (net.Conn, error)

func SOCKS5Greeting(ctx context.Context, endpoint Endpoint) error {
	return socks5Greeting(ctx, endpoint, (&net.Dialer{}).DialContext)
}

func socks5Greeting(ctx context.Context, endpoint Endpoint, dial DialFunc) error {
	if !endpoint.Valid() {
		return fmt.Errorf("invalid loopback endpoint")
	}
	probeCtx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	conn, err := dial(probeCtx, "tcp", endpoint.address())
	if err != nil {
		return fmt.Errorf("loopback SOCKS health connection failed")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(healthTimeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("SOCKS greeting write failed")
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(conn, response); err != nil {
		return fmt.Errorf("SOCKS greeting response failed")
	}
	if response[0] != 0x05 || response[1] != 0x00 {
		return fmt.Errorf("SOCKS greeting rejected")
	}
	return nil
}
