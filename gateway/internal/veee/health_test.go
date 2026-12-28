package veee

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
)

func TestSOCKS5GreetingUsesOnlyLocalHandshake(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		buf := make([]byte, 3)
		if _, err := io.ReadFull(server, buf); err != nil {
			done <- err
			return
		}
		if string(buf) != string([]byte{0x05, 0x01, 0x00}) {
			done <- errors.New("unexpected greeting")
			return
		}
		_, err := server.Write([]byte{0x05, 0x00})
		done <- err
	}()

	if err := socks5Greeting(context.Background(), Endpoint{Host: "127.0.0.1", Port: 12345}, func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	}); err != nil {
		t.Fatalf("socks5Greeting() error = %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("mock listener error = %v", err)
	}
}

func TestSOCKS5GreetingRejectsAuthenticationAndBadVersion(t *testing.T) {
	for _, response := range [][2]byte{{0x05, 0x02}, {0x04, 0x00}} {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			buf := make([]byte, 3)
			_, _ = io.ReadFull(server, buf)
			_, _ = server.Write(response[:])
		}()
		err := socks5Greeting(context.Background(), Endpoint{Host: "localhost", Port: 1}, func(context.Context, string, string) (net.Conn, error) {
			return client, nil
		})
		if err == nil {
			t.Fatalf("response %x unexpectedly accepted", response)
		}
	}
}
