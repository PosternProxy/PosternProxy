package caddy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/posternproxy/posternproxy/internal/accesslog"
)

var ownLogNames = []string{"access", "security", "waf"}

// allLogsConfig is generated configuration that writes the security, access
// and WAF logs.
func allLogsConfig(t *testing.T) []byte {
	t.Helper()
	in := accessLogInput()
	in.AccessLog = remoteAccessLog(100, 7, true)
	optIn(in, []int64{1, 3}, []int64{7}, []int64{9})
	config := []byte(buildJSON(t, in))
	got := slices.Sorted(maps.Keys(logSinks(decodeConfig(t, config))))
	if want := []string{"access", "default", "security", "waf"}; !slices.Equal(got, want) {
		t.Fatalf("fixture logs = %v, want %v", got, want)
	}
	return config
}

// decodeConfig keeps numbers as written, so a rewritten number is a difference.
func decodeConfig(t *testing.T, config []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(config))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		t.Fatalf("configuration is not valid JSON: %v", err)
	}
	return out
}

func withLog(t *testing.T, config []byte, name string) []byte {
	t.Helper()
	cfg := decodeConfig(t, config)
	logSinks(cfg)[name] = map[string]any{
		"writer": map[string]any{"output": "file", "filename": "/srv/other/" + name + ".log"},
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// refusal is the error a caller's load returns when Caddy answers 400 with
// text. The agent and the controller word the prefix differently.
func refusal(prefix, text string) error {
	body, err := json.Marshal(map[string]string{"error": text})
	if err != nil {
		panic(err)
	}
	return fmt.Errorf("%s%s", prefix, body)
}

const (
	agentRefusal      = "caddy POST /load: status 400: "
	controllerRefusal = "caddy POST /load returned 400: "
)

func openFailure(name, reason string) string {
	return "loading config: loading new config: setting up custom log '" + name + "': opening log writer using " +
		`&logging.FileWriter{Filename:"/var/log/posternproxy-waf/` + name + `.log", Mode:0x1a4, Roll:(*bool)(nil), RollSizeMB:5}: ` + reason
}

// fakeCaddy refuses a configuration while it still contains an unwritable log,
// naming the first one in the order given, and accepts it otherwise.
type fakeCaddy struct {
	t          *testing.T
	prefix     string
	reason     string
	unwritable []string
	sent       [][]byte
}

func (f *fakeCaddy) load(config []byte) error {
	f.sent = append(f.sent, bytes.Clone(config))
	if len(f.sent) > 10 {
		f.t.Fatal("configuration was sent more than ten times")
	}
	sinks := logSinks(decodeConfig(f.t, config))
	for _, name := range f.unwritable {
		if _, present := sinks[name]; present {
			return refusal(f.prefix, openFailure(name, f.reason))
		}
	}
	return nil
}

func assertOnlyLogsRemoved(t *testing.T, original, sent []byte, removed []string) {
	t.Helper()
	want := decodeConfig(t, original)
	for _, name := range removed {
		delete(logSinks(want), name)
	}
	if got := decodeConfig(t, sent); !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		t.Fatalf("configuration without %v differs beyond those logs: %s", removed, firstDifference(string(wantJSON), string(gotJSON)))
	}
}

func TestLoadRemovesOnlyTheUnwritableLogs(t *testing.T) {
	original := allLogsConfig(t)
	for _, order := range [][]string{
		{"security"}, {"access"}, {"waf"},
		{"security", "access"}, {"access", "security"},
		{"security", "waf"}, {"waf", "security"},
		{"access", "waf"}, {"waf", "access"},
		{"security", "access", "waf"}, {"security", "waf", "access"},
		{"access", "security", "waf"}, {"access", "waf", "security"},
		{"waf", "security", "access"}, {"waf", "access", "security"},
	} {
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			caddy := &fakeCaddy{t: t, prefix: agentRefusal, reason: "mkdir /var/log/posternproxy-waf: permission denied", unwritable: order}
			off, err := LoadWithoutUnwritableLogs(original, caddy.load)
			if err != nil {
				t.Fatalf("load failed: %v", err)
			}
			if want := slices.Sorted(slices.Values(order)); !slices.Equal(off, want) {
				t.Fatalf("off = %v, want %v", off, want)
			}
			if len(caddy.sent) != len(order)+1 {
				t.Fatalf("configuration sent %d times, want %d", len(caddy.sent), len(order)+1)
			}
			if !bytes.Equal(caddy.sent[0], original) {
				t.Fatal("first attempt was modified")
			}
			for i, sent := range caddy.sent {
				assertOnlyLogsRemoved(t, original, sent, order[:i])
			}

			sinks := logSinks(decodeConfig(t, caddy.sent[len(order)]))
			for _, name := range ownLogNames {
				if _, present := sinks[name]; present == slices.Contains(order, name) {
					t.Fatalf("log %s present = %v with %v unwritable", name, present, order)
				}
			}
			def, _ := sinks["default"].(map[string]any)
			exclude := slices.Sorted(slices.Values(stringList(def["exclude"])))
			if want := []string{"http.handlers.waf", accesslog.LoggerName}; !slices.Equal(exclude, want) {
				t.Fatalf("default log exclude = %v, want %v", exclude, want)
			}
		})
	}
}

func TestLoadRecognizesOpenFailuresFromBothCallersAndAnyReason(t *testing.T) {
	original := allLogsConfig(t)
	for _, prefix := range []string{agentRefusal, controllerRefusal} {
		for _, reason := range []string{
			"mkdir /var/log/posternproxy-waf: permission denied",
			"mkdir /var/log/posternproxy-waf: read-only file system",
			"open /var/log/posternproxy-waf/security.log: permission denied",
			"mkdir /var/log/posternproxy-waf: not a directory",
			`mkdir C:\logs: The system cannot find the path specified.`,
		} {
			t.Run(prefix+reason, func(t *testing.T) {
				caddy := &fakeCaddy{t: t, prefix: prefix, reason: reason, unwritable: []string{"security"}}
				off, err := LoadWithoutUnwritableLogs(original, caddy.load)
				if err != nil || !slices.Equal(off, []string{"security"}) || len(caddy.sent) != 2 {
					t.Fatalf("off=%v err=%v attempts=%d, want security off after 2 attempts", off, err, len(caddy.sent))
				}
			})
		}
	}
}

func TestLoadSendsAnAcceptedConfigurationOnceUnmodified(t *testing.T) {
	generated := allLogsConfig(t)
	var spaced bytes.Buffer
	if err := json.Indent(&spaced, generated, "", "  "); err != nil {
		t.Fatal(err)
	}
	for name, config := range map[string][]byte{
		"generated": generated,
		"indented":  spaced.Bytes(),
		"no logs":   []byte(`{"apps": {}}`),
	} {
		t.Run(name, func(t *testing.T) {
			caddy := &fakeCaddy{t: t}
			want := bytes.Clone(config)
			off, err := LoadWithoutUnwritableLogs(config, caddy.load)
			if err != nil || len(off) != 0 {
				t.Fatalf("off=%v err=%v, want every log on", off, err)
			}
			if len(caddy.sent) != 1 || !bytes.Equal(caddy.sent[0], want) {
				t.Fatalf("configuration was sent %d times or modified", len(caddy.sent))
			}
		})
	}
}

func TestLoadKeepsOtherRefusalsAsSingleAttempts(t *testing.T) {
	base := allLogsConfig(t)
	config := withLog(t, base, "audit")
	const loading = "loading config: loading new config: "
	for name, refused := range map[string]error{
		"unrelated": refusal(agentRefusal, loading+"loading http app module: provision http: getting tls app: unknown module: tls.issuance.example"),
		"log named without an open failure": refusal(agentRefusal, loading+
			"setting up custom log 'security': loading log encoder module: unknown module: caddy.logging.encoders.filter"),
		"log path in an unrelated failure": refusal(agentRefusal, loading+
			"loading http app module: provision http: server http: file_server root /var/log/posternproxy-waf/security.log: permission denied"),
		"log of another owner": refusal(agentRefusal, loading+
			`setting up custom log 'audit': opening log writer using &logging.FileWriter{Filename:"/srv/security/access.log"}: mkdir /srv/security: permission denied`),
		"default log": refusal(agentRefusal, loading+
			`setting up default log: opening log writer using &logging.FileWriter{Filename:"/var/log/posternproxy-waf/security.log"}: permission denied`),
		"name containing a known log": refusal(agentRefusal, loading+
			`setting up custom log 'security2': opening log writer using &logging.FileWriter{Filename:"/srv/a.log"}: permission denied`),
		"caddy unreachable": errors.New("caddy POST /load: dial tcp 127.0.0.1:2019: connect: connection refused"),
	} {
		t.Run(name, func(t *testing.T) {
			attempts := 0
			off, err := LoadWithoutUnwritableLogs(config, func(sent []byte) error {
				attempts++
				if attempts > 10 {
					t.Fatal("configuration was sent more than ten times")
				}
				if !bytes.Equal(sent, config) {
					t.Error("a different configuration was sent")
				}
				return refused
			})
			if !errors.Is(err, refused) || err.Error() != refused.Error() {
				t.Fatalf("err = %v, want the original error", err)
			}
			if attempts != 1 || len(off) != 0 {
				t.Fatalf("attempts=%d off=%v, want one attempt and no log off", attempts, off)
			}
		})
	}
}

func TestLoadStopsWhenARemovedLogIsRefusedAgain(t *testing.T) {
	attempts := 0
	_, err := LoadWithoutUnwritableLogs(allLogsConfig(t), func([]byte) error {
		attempts++
		if attempts > 10 {
			t.Fatal("configuration was sent more than ten times")
		}
		return refusal(agentRefusal, openFailure("security", "permission denied"))
	})
	if err == nil {
		t.Fatal("a configuration Caddy never accepted was reported as loaded")
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want one retry for the one log", attempts)
	}
}

func TestLoadFailsWhenTheRetryIsRefusedForAnotherReason(t *testing.T) {
	attempts := 0
	_, err := LoadWithoutUnwritableLogs(allLogsConfig(t), func([]byte) error {
		attempts++
		switch attempts {
		case 1:
			return refusal(agentRefusal, openFailure("waf", "permission denied"))
		case 2:
			return refusal(agentRefusal, "loading config: loading new config: http app module: start: listening on :80: bind: address already in use")
		}
		t.Fatal("configuration was sent again after an unrelated refusal")
		return nil
	})
	if err == nil || attempts != 2 {
		t.Fatalf("err=%v attempts=%d, want a failure after the one retry", err, attempts)
	}
}
