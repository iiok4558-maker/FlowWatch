package runtime

import (
	"fmt"
	"os/exec"
	"strings"
)

// BootSessionID reads the current macOS boot identity without changing system
// state. Callers must inject this function in tests and never persist the
// returned value into shareable reports.
func BootSessionID() (string, error) {
	output, err := exec.Command("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid").Output()
	if err != nil {
		return "", fmt.Errorf("read boot session identity: %w", err)
	}
	value := strings.TrimSpace(string(output))
	if value == "" {
		return "", fmt.Errorf("boot session identity is empty")
	}
	return value, nil
}
