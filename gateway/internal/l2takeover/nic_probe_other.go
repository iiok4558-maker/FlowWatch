//go:build !darwin

package l2takeover

import "fmt"

type unsupportedBPFBackend struct{}

func newPlatformBPFBackend() BPFBackend {
	return unsupportedBPFBackend{}
}

func (unsupportedBPFBackend) OpenFirstAvailable() (BPFHandle, int, int, error) {
	return nil, 0, 0, fmt.Errorf("BPF capability probe requires macOS Darwin")
}

func (unsupportedBPFBackend) QueryInterfaceLink(string) (InterfaceLinkState, error) {
	return InterfaceLinkState{}, fmt.Errorf("interface media probe requires macOS Darwin")
}
