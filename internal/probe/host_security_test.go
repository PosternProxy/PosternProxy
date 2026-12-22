package probe

import "testing"

func TestParseUFWConf(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{"enabled", "# comment\nENABLED=yes\n", ServiceActive},
		{"disabled", "ENABLED=no\n", ServiceDisabled},
		{"missing key", "LOGLEVEL=low\n", ServiceDisabled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseUFWConf(tt.data); got != tt.want {
				t.Errorf("parseUFWConf() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseSSHDPort(t *testing.T) {
	tests := []struct {
		name string
		data string
		want int
	}{
		{"default when commented", "#Port 2222\nPermitRootLogin no\n", 22},
		{"custom port", "Port 2222\n", 2222},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseSSHDPort(tt.data); got != tt.want {
				t.Errorf("parseSSHDPort() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestParseWildcardListeningPorts(t *testing.T) {
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234
   1: 0100007F:0051 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1235
`
	ports := parseWildcardListeningPorts(sample)
	if !ports[22] {
		t.Errorf("expected port 22 wildcard listener to be detected")
	}
	if ports[81] {
		t.Errorf("did not expect loopback port 81 to be marked wildcard")
	}
}

func TestUFWAllowsAnywhere(t *testing.T) {
	rules := `
-A ufw-user-input -p tcp --dport 22 -j ACCEPT
-A ufw-user-input -s 10.0.0.0/8 -p tcp --dport 81 -j ACCEPT
`
	if !ufwAllowsAnywhere(rules, 22) {
		t.Errorf("expected port 22 without -s filter to be open anywhere")
	}
	if ufwAllowsAnywhere(rules, 81) {
		t.Errorf("expected port 81 restricted to 10.0.0.0/8 not to be open anywhere")
	}
}

func TestParseListenPort(t *testing.T) {
	if port, wc := parseListenPort(":81"); port != 81 || !wc {
		t.Errorf(":81 = (%d, %v), want (81, true)", port, wc)
	}
	if port, wc := parseListenPort("127.0.0.1:81"); port != 81 || wc {
		t.Errorf("127.0.0.1:81 = (%d, %v), want (81, false)", port, wc)
	}
}
