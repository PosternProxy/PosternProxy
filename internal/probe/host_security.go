package probe

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Security state constants reported per server.
const (
	ServiceActive   = "active"
	ServiceInactive = "inactive"
	ServiceDisabled = "disabled"
	ServiceMissing  = "missing"
	ServiceUnknown  = "unknown"
)

// HostSecurityStatus summarizes host-level protections and public exposure for
// one managed server (controller or remote agent).
type HostSecurityStatus struct {
	CrowdSec          string `json:"crowdsec"`
	UFW               string `json:"ufw"`
	SSHExposed        *bool  `json:"ssh_exposed,omitempty"`
	ControllerExposed *bool  `json:"controller_exposed,omitempty"`
}

// HostSecurityOptions configures optional controller-specific exposure checks.
type HostSecurityOptions struct {
	ControllerListen string
}

// HostSecurity inspects the current host for CrowdSec, UFW, SSH exposure, and
// (when ControllerListen is set) management listener exposure.
func HostSecurity(opts HostSecurityOptions) HostSecurityStatus {
	if runtime.GOOS != "linux" {
		return HostSecurityStatus{
			CrowdSec: ServiceUnknown,
			UFW:      ServiceUnknown,
		}
	}

	crowdsec := detectCrowdSec()
	ufw := detectUFW()

	sshPort := readSSHDPort("/etc/ssh/sshd_config")
	wildcardPorts := readWildcardListeningPorts("/proc/net/tcp", "/proc/net/tcp6")
	rules := readUFWRules("/etc/ufw/user.rules", "/etc/ufw/user6.rules")

	sshExposed := isPortPubliclyExposed(sshPort, wildcardPorts, ufw, rules)
	out := HostSecurityStatus{
		CrowdSec:   crowdsec,
		UFW:        ufw,
		SSHExposed: &sshExposed,
	}

	if opts.ControllerListen != "" {
		if port, wildcard := parseListenPort(opts.ControllerListen); port > 0 {
			exposed := wildcard && isFirewallOpen(port, ufw, rules)
			out.ControllerExposed = &exposed
		}
	}
	return out
}

func detectCrowdSec() string {
	if err := exec.Command("systemctl", "is-active", "--quiet", "crowdsec").Run(); err == nil {
		return ServiceActive
	}
	if _, err := exec.LookPath("crowdsec"); err == nil {
		return ServiceInactive
	}
	for _, p := range []string{"/usr/bin/crowdsec", "/lib/systemd/system/crowdsec.service", "/etc/systemd/system/crowdsec.service"} {
		if _, err := os.Stat(p); err == nil {
			return ServiceInactive
		}
	}
	return ServiceMissing
}

func detectUFW() string {
	if _, err := exec.LookPath("ufw"); err != nil {
		if _, statErr := os.Stat("/usr/sbin/ufw"); statErr != nil {
			return ServiceMissing
		}
	}
	if data, err := os.ReadFile("/etc/ufw/ufw.conf"); err == nil {
		return parseUFWConf(string(data))
	}
	return ServiceDisabled
}

func parseUFWConf(data string) string {
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "ENABLED" {
			if strings.EqualFold(strings.Trim(strings.TrimSpace(v), `"'`), "yes") {
				return ServiceActive
			}
			return ServiceDisabled
		}
	}
	return ServiceDisabled
}

func readSSHDPort(path string) int {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return 22
	}
	return parseSSHDPort(string(data))
}

func parseSSHDPort(data string) int {
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
				return p
			}
		}
	}
	return 22
}

func readWildcardListeningPorts(paths ...string) map[int]bool {
	ports := make(map[int]bool)
	for _, p := range paths {
		if data, err := os.ReadFile(filepath.Clean(p)); err == nil {
			for port := range parseWildcardListeningPorts(string(data)) {
				ports[port] = true
			}
		}
	}
	return ports
}

func parseWildcardListeningPorts(procNetTCP string) map[int]bool {
	ports := make(map[int]bool)
	for _, line := range strings.Split(procNetTCP, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[3] != "0A" { // 0A = TCP_LISTEN
			continue
		}
		addrHex, portHex, ok := strings.Cut(fields[1], ":")
		if !ok {
			continue
		}
		if addrHex != "00000000" && addrHex != "00000000000000000000000000000000" {
			continue
		}
		if port, err := strconv.ParseInt(portHex, 16, 32); err == nil && port > 0 {
			ports[int(port)] = true
		}
	}
	return ports
}

func readUFWRules(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		if data, err := os.ReadFile(filepath.Clean(p)); err == nil {
			b.Write(data)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func isPortPubliclyExposed(port int, wildcardPorts map[int]bool, ufwState, rules string) bool {
	if !wildcardPorts[port] {
		return false
	}
	return isFirewallOpen(port, ufwState, rules)
}

func isFirewallOpen(port int, ufwState, rules string) bool {
	if ufwState != ServiceActive {
		return true
	}
	return ufwAllowsAnywhere(rules, port)
}

func ufwAllowsAnywhere(rules string, port int) bool {
	dport := "--dport " + strconv.Itoa(port)
	for _, line := range strings.Split(rules, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A ufw-user-input") {
			continue
		}
		if !strings.Contains(line, "-p tcp") || !strings.Contains(line, dport) || !strings.Contains(line, "-j ACCEPT") {
			continue
		}
		if !strings.Contains(line, " -s ") {
			return true
		}
	}
	return false
}

func parseListenPort(listen string) (int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	wildcard := host == "" || host == "0.0.0.0" || host == "::"
	return port, wildcard
}
