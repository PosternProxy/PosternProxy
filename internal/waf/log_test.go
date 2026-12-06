package waf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseLineKeepsRuleAndDropsQuery(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	msg := `Coraza: Warning. [unique_id "App.Example"] [uri "/search?q=1#frag"] [id "942100"]`
	match, ok := ParseLine(logLine(msg, 1_733_400_000.25), now)
	if !ok {
		t.Fatal("expected a match")
	}
	if match.RuleID != "942100" || match.Action != ActionLogged || match.Path != "/search" || match.Domain != "app.example" {
		t.Fatalf("match = %+v", match)
	}
	if !match.ObservedAt.Equal(time.Unix(1_733_400_000, int64(0.25*float64(time.Second))).UTC()) {
		t.Fatalf("time = %s", match.ObservedAt)
	}
	denied, ok := ParseLine(logLine(`[id "949110"] [uri "/"] [unique_id "app.example"] Access denied`, 0), now)
	if !ok || denied.Action != ActionDenied || denied.Path != "/" || !denied.ObservedAt.Equal(now) {
		t.Fatalf("denied = %+v ok=%v", denied, ok)
	}
}

func TestParseLineSkipsLinesWithoutARule(t *testing.T) {
	now := time.Now()
	for _, msg := range []string{
		"WAF rule violation detected",
		"key not found",
		`[id "942100"] [uri "/a\\b"]`,
		`[id "942100"] [uri "search"]`,
	} {
		if _, ok := ParseLine(logLine(msg, 10), now); ok {
			t.Fatalf("accepted %q", msg)
		}
	}
	blank, ok := ParseLine(logLine(`[id "942100"] [uri "/"] [unique_id "localhost"]`, 10), now)
	if !ok || blank.Domain != "" {
		t.Fatalf("single-label host = %+v ok=%v", blank, ok)
	}
	random, ok := ParseLine(logLine(`[id "942100"] [uri "/"] [unique_id "abcd1234abcd1234"]`, 10), now)
	if !ok || random.Domain != "" {
		t.Fatalf("random id = %+v ok=%v", random, ok)
	}
	colon, ok := ParseLine(logLine(`[id "942100"] [uri "/"] [unique_id "app.example:443"]`, 10), now)
	if !ok || colon.Domain != "" {
		t.Fatalf("host:port = %+v ok=%v", colon, ok)
	}
}

func TestConsumeFollowsOffsetAndStopsOnPartialLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, LogFileName)
	first := logLine(`[id "942100"] [uri "/one?x=1"] [unique_id "one.example"]`, 10)
	second := logLine(`[id "949110"] [uri "/two"] [unique_id "two.example"] Access denied`, 11)
	body := first + "\n" + second + "\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	matches, next, err := Consume(path, 0, 1)
	if err != nil || len(matches) != 1 || matches[0].Path != "/one" || matches[0].Domain != "one.example" {
		t.Fatalf("first read matches=%+v next=%d err=%v", matches, next, err)
	}
	rest, end, err := Consume(path, next, 10)
	if err != nil || len(rest) != 1 || rest[0].Action != ActionDenied || end != int64(len(body)) {
		t.Fatalf("second read matches=%+v end=%d err=%v", rest, end, err)
	}
	if err := os.WriteFile(path, []byte(first+"\npartial"), 0o644); err != nil {
		t.Fatal(err)
	}
	again, partialEnd, err := Consume(path, int64(len(first)+1), 10)
	if err != nil || len(again) != 0 || partialEnd != int64(len(first)+1) {
		t.Fatalf("partial matches=%+v end=%d err=%v", again, partialEnd, err)
	}
	short := []byte(first + "\n")
	if err := os.WriteFile(path, short, 0o644); err != nil {
		t.Fatal(err)
	}
	reset, resetEnd, err := Consume(path, 10_000, 10)
	if err != nil || len(reset) != 1 || resetEnd != int64(len(short)) {
		t.Fatalf("shrink matches=%d end=%d err=%v", len(reset), resetEnd, err)
	}
	if err := WriteOffset(path, resetEnd); err != nil {
		t.Fatal(err)
	}
	got, err := ReadOffset(path)
	if err != nil || got != resetEnd {
		t.Fatalf("offset = %d err=%v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path + ".pos")
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("offset mode = %o", info.Mode().Perm())
		}
	}
}

func TestLogPathAlignment(t *testing.T) {
	if err := ValidLogPath(RemoteLogPath); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "a\\b", "a\"b", "a\nb"} {
		if err := ValidLogPath(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	original := []byte(`{"filename":"` + RemoteLogPath + `"}`)
	if string(AlignLogPath(original, RemoteLogPath)) != string(original) {
		t.Fatal("same path was rewritten")
	}
	got := string(AlignLogPath(original, `C:\logs\matches.log`))
	if runtime.GOOS == "windows" {
		if !strings.Contains(got, "C:/logs/matches.log") || strings.Contains(got, RemoteLogPath) {
			t.Fatalf("aligned = %s", got)
		}
	} else if got != string(original) {
		t.Fatalf("backslash path was written into config: %s", got)
	}
	if string(AlignLogPath(original, "bad\"path")) != string(original) {
		t.Fatal("unsafe path was written into config")
	}
	t.Setenv(EnvLog, `D:\waf\matches.log`)
	want := `D:\waf\matches.log`
	if runtime.GOOS == "windows" {
		want = "D:/waf/matches.log"
	}
	if ControllerLogPath("data") != want || AgentLogPath() != want {
		t.Fatalf("controller %s agent %s", ControllerLogPath("data"), AgentLogPath())
	}
}

func TestControllerLogPathFallsBack(t *testing.T) {
	t.Setenv(EnvLog, "")
	got := ControllerLogPath("data")
	if strings.ContainsAny(got, "\\\"\n") {
		t.Fatalf("path = %s", got)
	}
	if got != RemoteLogPath && got != "data/matches.log" {
		t.Fatalf("path = %s", got)
	}
}

func logLine(msg string, ts float64) string {
	body, err := json.Marshal(map[string]any{
		"level":  "warn",
		"ts":     ts,
		"logger": "http.handlers.waf",
		"msg":    msg,
	})
	if err != nil {
		panic(err)
	}
	return string(body)
}
