package caddybuild

import (
	"debug/buildinfo"
	"fmt"
	"runtime/debug"
)

// Version reads the installed artifact without executing it.
func Version(path string) (string, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read Caddy version: %w", err)
	}
	return moduleVersion(info)
}

func moduleVersion(info *debug.BuildInfo) (string, error) {
	for _, dep := range append([]*debug.Module{&info.Main}, info.Deps...) {
		if dep.Path != "github.com/caddyserver/caddy/v2" {
			continue
		}
		if dep.Replace != nil {
			dep = dep.Replace
		}
		if dep.Version == "" {
			return "(devel)", nil
		}
		return dep.Version, nil
	}
	return "", fmt.Errorf("caddy module absent from build information")
}
