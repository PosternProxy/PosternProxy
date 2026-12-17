// Package waf embeds the pinned OWASP CRS and writes it to a managed directory
// the local Caddy, or a remote agent, can read. Servers never fetch rules.
package waf

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

//go:embed ruleset
var embedded embed.FS

const (
	// Version is the OWASP CRS release under ruleset/.
	Version = "v4.25.0"
	// ConfigVersion is the Coraza release whose recommended base config is vendored.
	ConfigVersion = "v3.8.1"

	ModeDetection = "detection"
	ModeBlocking  = "blocking"

	// DirName is the directory created inside a server's certificate runtime root
	// so the Caddy user, already in that group, can read the rules.
	DirName = "coraza"

	// RemoteRuntimeRoot is the certificate runtime directory a remote agent uses
	// unless POSTERNPROXY_CERT_RUNTIME_DIR overrides it. Generated config for a
	// remote server references this root; the agent rewrites the prefix when
	// its runtime directory differs.
	RemoteRuntimeRoot = "/run/posternproxy-agent-certs"

	// allowedMethods replaces the CRS default of GET HEAD POST OPTIONS, which
	// refuses every edit and delete made through a REST API, the management
	// UI's own included. CRS reserves rule 900200 for this setting.
	allowedMethods = `SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'"`
)

// Dir is the ruleset directory inside a certificate runtime root.
func Dir(runtimeRoot string) string {
	return filepath.Join(runtimeRoot, DirName)
}

// Files returns the vendored ruleset plus the detection and blocking engine files.
func Files() (map[string][]byte, error) {
	out := make(map[string][]byte)
	err := fs.WalkDir(embedded, "ruleset", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel := strings.TrimPrefix(name, "ruleset/")
		data, err := embedded.ReadFile(name)
		if err != nil {
			return err
		}
		if err := validName(rel); err != nil {
			return err
		}
		out[rel] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("embedded waf ruleset is empty")
	}
	out["detection.conf"] = []byte("SecAuditEngine Off\nSecRuleEngine DetectionOnly\n")
	out["blocking.conf"] = []byte("SecAuditEngine Off\nSecRuleEngine On\n")
	return out, nil
}

// Write lays the embedded ruleset down at dir. A second write of the same
// bytes leaves the files unchanged and removes anything else in the tree, so
// a stale rule cannot stay in the glob the handler loads.
func Write(dir string) error {
	files, err := Files()
	if err != nil {
		return err
	}
	return WriteFiles(dir, files)
}

// WriteFiles writes a ruleset map. Names are relative slash paths. The
// directory is created group-readable so the Caddy user can open it.
func WriteFiles(dir string, files map[string][]byte) error {
	if err := prepareDir(dir); err != nil {
		return err
	}
	keep := make(map[string]bool, len(files))
	for name, data := range files {
		if err := validName(name); err != nil {
			return err
		}
		dest := filepath.Join(dir, filepath.FromSlash(name))
		if err := within(dir, dest); err != nil {
			return err
		}
		if err := ensureDir(filepath.Dir(dest)); err != nil {
			return err
		}
		if err := writeOne(dest, data); err != nil {
			return fmt.Errorf("write ruleset file %s: %w", name, err)
		}
		keep[name] = true
	}
	return prune(dir, keep)
}

// Directives is the coraza-caddy `directives` value for mode. The engine file
// is included last so it overrides the recommended config's DetectionOnly default.
// Local policy is inline rather than in a ruleset file: Caddy skips a reload when
// the config JSON is unchanged, so a file-only change would not take effect.
func Directives(dir, mode string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("waf ruleset directory is not configured")
	}
	engine, err := engineFile(mode)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, name := range []string{"coraza.conf", "crs-setup.conf", "rules/*.conf", engine} {
		slash := filepath.ToSlash(filepath.Join(dir, filepath.FromSlash(name)))
		if strings.ContainsAny(slash, "\"\n\r") {
			return "", fmt.Errorf("waf ruleset path cannot be quoted safely")
		}
		fmt.Fprintf(&b, "Include %q\n", slash)
		if name == "crs-setup.conf" {
			b.WriteString(allowedMethods + "\n")
		}
	}
	return b.String(), nil
}

// AlignConfig rewrites the canonical remote ruleset directory to the directory
// the agent wrote, when an operator moved the certificate runtime root.
func AlignConfig(config []byte, writtenDir string) []byte {
	from := filepath.ToSlash(Dir(RemoteRuntimeRoot))
	to := filepath.ToSlash(writtenDir)
	if from == to || to == "" {
		return config
	}
	return bytes.ReplaceAll(config, []byte(from), []byte(to))
}

func engineFile(mode string) (string, error) {
	switch mode {
	case "", ModeDetection:
		return "detection.conf", nil
	case ModeBlocking:
		return "blocking.conf", nil
	default:
		return "", fmt.Errorf("waf mode must be detection or blocking")
	}
}

func validName(name string) error {
	if name == "" || strings.Contains(name, `\`) || path.IsAbs(name) {
		return fmt.Errorf("invalid ruleset path")
	}
	cleaned := path.Clean(name)
	if cleaned != name || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("invalid ruleset path")
	}
	return nil
}

func prepareDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("waf ruleset directory is not configured")
	}
	if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("ruleset directory is a symlink")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	return ensureDir(dir)
}

func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil { // #nosec G301 -- group-traversable ruleset directory, matching the certificate runtime tree
		return err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("ruleset directory is not a real directory")
	}
	if err := os.Chmod(dir, 0o750); err != nil { // #nosec G302 -- 0750 lets the Caddy group traverse the ruleset
		return err
	}
	return setGroup(dir)
}

func writeOne(dest string, data []byte) error {
	if err := rejectSymlink(dest); err != nil {
		return err
	}
	existing, err := os.ReadFile(dest) // #nosec G304 -- dest is a cleaned path inside the managed ruleset directory
	if err == nil && bytes.Equal(existing, data) {
		return finishFile(dest)
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".ruleset-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_, writeErr := tmp.Write(data)
	modeErr := tmp.Chmod(0o640) // #nosec G302 -- 0640 lets the Caddy group read the rules
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	for _, err := range []error{writeErr, modeErr, syncErr, closeErr} {
		if err != nil {
			return err
		}
	}
	if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	return finishFile(dest)
}

func finishFile(dest string) error {
	if err := os.Chmod(dest, 0o640); err != nil { // #nosec G302 -- 0640 lets the Caddy group read the rules
		return err
	}
	return setGroup(dest)
}

func rejectSymlink(dest string) error {
	info, err := os.Lstat(dest)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return fmt.Errorf("ruleset path is not a regular file")
	}
	return nil
}

func within(root, target string) error {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return fmt.Errorf("ruleset path escapes the directory")
	}
	return nil
}

func prune(dir string, keep map[string]bool) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var stale []string
	err = filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || name == dir {
			return err
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil || !filepath.IsLocal(rel) {
			return fmt.Errorf("ruleset path escapes the directory")
		}
		info, err := root.Lstat(rel)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink in ruleset directory")
		}
		if !entry.IsDir() && !keep[filepath.ToSlash(rel)] {
			stale = append(stale, rel)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, rel := range stale {
		if err := root.Remove(rel); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
