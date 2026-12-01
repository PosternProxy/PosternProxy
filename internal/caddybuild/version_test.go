package caddybuild

import (
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestModuleVersion(t *testing.T) {
	const core = "github.com/caddyserver/caddy/v2"
	for _, tc := range []struct {
		name string
		info debug.BuildInfo
		want string
	}{
		{"standard build", debug.BuildInfo{Main: debug.Module{Path: core, Version: "v2.10.2"}}, "v2.10.2"},
		{"xcaddy build", debug.BuildInfo{Deps: []*debug.Module{{Path: core, Version: "v2.10.2"}}}, "v2.10.2"},
		{"versioned replacement", debug.BuildInfo{Deps: []*debug.Module{{Path: core, Version: "v2.10.2", Replace: &debug.Module{Version: "v2.10.3"}}}}, "v2.10.3"},
		{"local replacement", debug.BuildInfo{Deps: []*debug.Module{{Path: core, Version: "v2.10.2", Replace: &debug.Module{Path: "../caddy"}}}}, "(devel)"},
		{"unrelated binary", debug.BuildInfo{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := moduleVersion(&tc.info)
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("moduleVersion = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestVersionMissingArtifact(t *testing.T) {
	if version, err := Version(filepath.Join(t.TempDir(), "missing")); err == nil || version != "" {
		t.Fatalf("Version = %q, %v; want unknown version with error", version, err)
	}
}
