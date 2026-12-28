package veee

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type State string

const (
	StateReady           State = "READY"
	StateDisabled        State = "DISABLED"
	StateInvalidEndpoint State = "INVALID_ENDPOINT"
	StateListenerMissing State = "LISTENER_MISSING"
	StateHealthFailed    State = "HEALTH_FAILED"
)

type Endpoint struct {
	Host string
	Port int
}

func (e Endpoint) Valid() bool {
	return (e.Host == "127.0.0.1" || e.Host == "localhost") && e.Port >= 1 && e.Port <= 65535
}

func (e Endpoint) address() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

type Result struct {
	State    State
	Endpoint Endpoint
}

type CommandFunc func(context.Context, string, ...string) ([]byte, error)
type ListenerPIDsFunc func(context.Context, Endpoint) ([]int, error)
type ProcessCommandFunc func(context.Context, int) (string, error)
type HealthFunc func(context.Context, Endpoint) error

type Detector struct {
	RunCommand     CommandFunc
	ListenerPIDs   ListenerPIDsFunc
	ProcessCommand ProcessCommandFunc
	Health         HealthFunc
}

func DefaultDetector() Detector {
	return Detector{
		RunCommand:     runCommand,
		ListenerPIDs:   listeningPIDs,
		ProcessCommand: processCommand,
		Health:         SOCKS5Greeting,
	}
}

func (d Detector) Detect(ctx context.Context) (Result, error) {
	defaults := DefaultDetector()
	if d.RunCommand == nil {
		d.RunCommand = defaults.RunCommand
	}
	if d.ListenerPIDs == nil {
		d.ListenerPIDs = defaults.ListenerPIDs
	}
	if d.ProcessCommand == nil {
		d.ProcessCommand = defaults.ProcessCommand
	}
	if d.Health == nil {
		d.Health = defaults.Health
	}
	output, err := d.RunCommand(ctx, "/usr/sbin/scutil", "--proxy")
	if err != nil {
		return Result{}, fmt.Errorf("Veee proxy settings unavailable")
	}
	state, endpoint, err := ParseProxySettings(string(output))
	if err != nil {
		return Result{State: StateInvalidEndpoint}, nil
	}
	if state == StateDisabled {
		return Result{State: StateDisabled}, nil
	}
	pids, err := d.ListenerPIDs(ctx, endpoint)
	if err != nil || len(pids) == 0 {
		return Result{State: StateListenerMissing}, nil
	}
	veeeCount := 0
	for _, pid := range pids {
		command, commandErr := d.ProcessCommand(ctx, pid)
		if commandErr == nil && IsVeeeCommand(command) {
			veeeCount++
		}
	}
	if veeeCount != 1 || len(pids) != 1 {
		return Result{State: StateListenerMissing}, nil
	}
	if err := d.Health(ctx, endpoint); err != nil {
		return Result{State: StateHealthFailed}, nil
	}
	return Result{State: StateReady, Endpoint: endpoint}, nil
}

func (d Detector) Resolve(ctx context.Context) (Result, error) {
	result, err := d.Detect(ctx)
	if err != nil {
		return Result{}, err
	}
	if result.State != StateReady {
		return result, fmt.Errorf("Veee adapter is not ready: %s", result.State)
	}
	return result, nil
}

func ParseProxySettings(output string) (State, Endpoint, error) {
	values := map[string]string{}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.Contains(line, ":") {
			continue
		}
		key, value, _ := strings.Cut(line, ":")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key != "SOCKSEnable" && key != "SOCKSProxy" && key != "SOCKSPort" {
			continue
		}
		if seen[key] && values[key] != value {
			return StateInvalidEndpoint, Endpoint{}, fmt.Errorf("conflicting SOCKS setting")
		}
		seen[key] = true
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return StateInvalidEndpoint, Endpoint{}, err
	}
	enabled, exists := values["SOCKSEnable"]
	if !exists {
		return StateInvalidEndpoint, Endpoint{}, fmt.Errorf("SOCKSEnable missing")
	}
	if enabled == "0" {
		return StateDisabled, Endpoint{}, nil
	}
	if enabled != "1" {
		return StateInvalidEndpoint, Endpoint{}, fmt.Errorf("invalid SOCKSEnable")
	}
	host, hostOK := values["SOCKSProxy"]
	portText, portOK := values["SOCKSPort"]
	port, portErr := strconv.Atoi(portText)
	if !hostOK || !portOK || portErr != nil {
		return StateInvalidEndpoint, Endpoint{}, fmt.Errorf("SOCKS endpoint incomplete")
	}
	endpoint := Endpoint{Host: host, Port: port}
	if !endpoint.Valid() {
		return StateInvalidEndpoint, Endpoint{}, fmt.Errorf("SOCKS endpoint invalid")
	}
	return StateReady, endpoint, nil
}

func IsVeeeCommand(command string) bool {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.Trim(fields[0], "\"'")))
	return base == "veee" || base == "veee+" || base == "veeeplus"
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

func listeningPIDs(ctx context.Context, endpoint Endpoint) ([]int, error) {
	output, err := runCommand(ctx, "/usr/sbin/lsof", "-nP", "-a", "-sTCP:LISTEN", "-iTCP@"+endpoint.Host+":"+strconv.Itoa(endpoint.Port), "-Fp")
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "p") {
			pid, err := strconv.Atoi(strings.TrimPrefix(line, "p"))
			if err == nil {
				pids = append(pids, pid)
			}
		}
	}
	return pids, nil
}

func processCommand(ctx context.Context, pid int) (string, error) {
	output, err := runCommand(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "command=")
	return strings.TrimSpace(string(output)), err
}
