// Command check runs every project check from one place: formatting, vet,
// static analysis, complexity and file-size limits, tests, security scanners,
// and the frontend pipeline. It replaces a task runner so the identical command
// works on Windows, Linux, and CI with nothing but the Go toolchain.
//
// The static analyzers run against every target GOOS (see analysisGOOS), so the
// _windows.go files and the !windows files are both checked no matter which OS
// runs the command. go test still runs only for the host OS.
//
// Usage:
//
//	go run ./scripts/check            # everything
//	go run ./scripts/check -go        # Go checks only
//	go run ./scripts/check -frontend  # frontend checks only
//	go run ./scripts/check -fast      # skip checks that fetch tools from the network
//	go run ./scripts/check -race      # run Go tests with the race detector
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tool versions, pinned so the check is reproducible in CI (ST-1 / SE-3).
// Bump these deliberately.
const (
	staticcheckVer = "v0.8.2"
	gocycloVer     = "v0.6.0"
	gosecVer       = "v2.30.0"
	gitleaksVer    = "v8.30.1"
	govulncheckVer = "v1.9.0"
)

// Maintainability limits (MT-2). maxComplexity is an adoption ceiling that
// ratchets down as hotspots are refactored, so complexity can only improve.
// 24 is the settled target: the functions sitting here (RestorePortable,
// installSystemdAgent, installWindows) are flat orchestration — long sequences
// of guarded calls, not complex logic — so further extraction would trade
// readability for the metric. Lower this only if a genuine refactor simplifies
// one of them; it is not a number to force toward.
const (
	maxFileLines  = 700
	maxComplexity = 24
)

// Go code the checks apply to. Excludes the vendored frontend node_modules and
// throwaway tmp/ trees that live under the module root.
var goPkgs = []string{"./cmd/...", "./internal/..."}

// goDirs mirrors goPkgs for tools that take directories instead of packages.
var goDirs = []string{"cmd", "internal"}

// analysisGOOS are the platforms the static analyzers run against so both the
// Windows-only and the !windows files are checked from any host.
var analysisGOOS = []string{"linux", "windows"}

type step struct {
	name  string
	dir   string   // working directory; "" means repo root
	argv  []string // external command to run; empty when fn is set
	fn    func() error
	fetch bool     // reaches the network to fetch a tool or advisory data
	env   []string // extra environment (e.g. "GOOS=linux") that overrides the inherited one
}

func (s step) run() error {
	if s.fn != nil {
		return s.fn()
	}
	cmd := exec.Command(s.argv[0], s.argv[1:]...)
	cmd.Dir = s.dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if len(s.env) > 0 {
		cmd.Env = withEnv(os.Environ(), s.env)
	}
	return cmd.Run()
}

func main() {
	var goOnly, feOnly, fast, race bool
	flag.BoolVar(&goOnly, "go", false, "run only Go checks")
	flag.BoolVar(&feOnly, "frontend", false, "run only frontend checks")
	flag.BoolVar(&fast, "fast", false, "skip checks that fetch tools or advisory data from the network")
	flag.BoolVar(&race, "race", false, "run Go tests with the race detector (needs a C toolchain)")
	flag.Parse()

	runGo := !feOnly
	runFE := !goOnly

	var steps []step
	// The branch guard runs first and in every mode: working directly on the
	// protected branch is a process error no language-specific check would catch.
	steps = append(steps, step{name: "branch guard", fn: branchGuard})
	if runGo {
		// Build the external analyzers as host-native binaries so they can be
		// run under any GOOS; `go run tool@ver` would cross-compile the tool.
		var staticcheckBin, gosecBin string
		if !fast {
			var err error
			fmt.Println("== install analysis tools")
			if staticcheckBin, err = installTool("honnef.co/go/tools/cmd/staticcheck", staticcheckVer, "staticcheck"); err != nil {
				fatal(err)
			}
			if gosecBin, err = installTool("github.com/securego/gosec/v2/cmd/gosec", gosecVer, "gosec"); err != nil {
				fatal(err)
			}
		}

		steps = append(steps, step{name: "gofmt", fn: gofmtCheck})
		for _, goos := range analysisGOOS {
			steps = append(steps,
				step{name: "go vet (" + goos + ")", env: []string{"GOOS=" + goos}, argv: concat([]string{"go", "vet"}, goPkgs)},
				step{name: "staticcheck (" + goos + ")", fetch: true, env: []string{"GOOS=" + goos}, argv: concat([]string{staticcheckBin}, goPkgs)},
			)
		}
		steps = append(steps,
			step{name: "gocyclo", fetch: true, argv: []string{"go", "run", "github.com/fzipp/gocyclo/cmd/gocyclo@" + gocycloVer, "-over", strconv.Itoa(maxComplexity), "-ignore", `_test\.go`, "cmd", "internal"}},
			step{name: "file size", fn: fileSizeCheck},
			step{name: "instructions", fn: instructionBudget},
			step{name: "adr", fn: adrConsistency},
			step{name: "ai-hygiene", fn: aiHygiene},
			step{name: "go test", fn: func() error { return goTestCheck(race) }},
		)
		// G104 (unchecked errors) fires on every deferred Close/io.Copy and
		// drowns the real findings; drop it and keep the rest of the ruleset.
		for _, goos := range analysisGOOS {
			steps = append(steps, step{name: "gosec (" + goos + ")", fetch: true, env: []string{"GOOS=" + goos}, argv: concat([]string{gosecBin, "-quiet", "-exclude=G104"}, goPkgs)})
		}
		steps = append(steps,
			step{name: "govulncheck", fetch: true, argv: concat([]string{"go", "run", "golang.org/x/vuln/cmd/govulncheck@" + govulncheckVer}, goPkgs)},
			step{name: "gitleaks", fetch: true, argv: []string{"go", "run", "github.com/zricethezav/gitleaks/v8@" + gitleaksVer, "detect", "--no-banner", "--redact", "-c", ".gitleaks.toml"}},
		)
	}
	if runFE {
		steps = append(steps,
			step{name: "npm ci", dir: "frontend", fetch: true, argv: []string{"npm", "ci"}},
			step{name: "type-check", dir: "frontend", argv: []string{"npm", "run", "type-check"}},
			step{name: "lint", dir: "frontend", argv: []string{"npm", "run", "lint:check"}},
			step{name: "build", dir: "frontend", argv: []string{"npm", "run", "build"}},
			step{name: "npm audit", dir: "frontend", fetch: true, argv: []string{"npm", "audit", "--audit-level=moderate"}},
		)
	}

	start := time.Now()
	for _, s := range steps {
		if fast && s.fetch {
			fmt.Printf("== %-12s  skipped (-fast)\n", s.name)
			continue
		}
		fmt.Printf("== %s\n", s.name)
		if err := s.run(); err != nil {
			fmt.Fprintf(os.Stderr, "\nFAILED: %s: %v\n", s.name, err)
			os.Exit(1)
		}
	}
	fmt.Printf("\nAll checks passed in %s.\n", time.Since(start).Round(time.Second))
}

// concat flattens a fixed prefix and a slice of arguments into one argv.
func concat(prefix, rest []string) []string {
	return append(append([]string{}, prefix...), rest...)
}

// fatal prints the error and exits nonzero.
func fatal(err error) {
	fmt.Fprintf(os.Stderr, "\nFAILED: %v\n", err)
	os.Exit(1)
}

// installTool builds a Go tool as a host-native binary with `go install` and
// returns its path, so it can analyze any GOOS (plain `go run tool@ver` would
// cross-compile the tool itself for the target GOOS and fail to execute).
func installTool(pkg, version, bin string) (string, error) {
	cmd := exec.Command("go", "install", pkg+"@"+version)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("install %s@%s: %w", pkg, version, err)
	}
	dir := goEnv("GOBIN")
	if dir == "" {
		dir = filepath.Join(goEnv("GOPATH"), "bin")
	}
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	return filepath.Join(dir, bin), nil
}

// goEnv returns a single trimmed `go env` value.
func goEnv(key string) string {
	out, err := exec.Command("go", "env", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// withEnv returns base with any keys that overrides sets removed, then the
// overrides appended, so the override values win regardless of how the platform
// handles duplicate keys.
func withEnv(base, overrides []string) []string {
	drop := map[string]bool{}
	for _, kv := range overrides {
		if i := strings.IndexByte(kv, '='); i > 0 {
			drop[kv[:i]] = true
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if i := strings.IndexByte(kv, '='); i > 0 && drop[kv[:i]] {
			continue
		}
		out = append(out, kv)
	}
	return append(out, overrides...)
}

// gofmtCheck fails (without rewriting) when any Go file is not gofmt-clean.
func gofmtCheck() error {
	out, err := exec.Command("gofmt", append([]string{"-l"}, goDirs...)...).Output()
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(out)) > 0 {
		return fmt.Errorf("not gofmt-clean:\n%s\nfix with: gofmt -w %s", out, strings.Join(goDirs, " "))
	}
	return nil
}

// goTestCheck runs the Go tests, prints how many ran (TS-12), and fails if a
// test fails or if no tests were discovered at all.
func goTestCheck(race bool) error {
	args := []string{"test", "-json", "-count=1"}
	if race {
		args = append(args, "-race")
	}
	args = append(args, goPkgs...)

	cmd := exec.Command("go", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}

	var tests, passed, failed, skipped, pkgsNoTest int
	var failedNames []string
	pkgOut := map[string][]string{} // buffered per-package output, shown only on failure
	dec := json.NewDecoder(stdout)
	for {
		var e struct{ Action, Package, Test, Output string }
		if err := dec.Decode(&e); err != nil {
			break
		}
		top := e.Test != "" && !strings.Contains(e.Test, "/") // a top-level test function
		switch e.Action {
		case "output":
			pkgOut[e.Package] = append(pkgOut[e.Package], e.Output)
		case "pass":
			if e.Test == "" {
				fmt.Printf("  ok   %s\n", e.Package)
				delete(pkgOut, e.Package)
			} else if top {
				tests, passed = tests+1, passed+1
			}
		case "skip":
			if e.Test == "" { // a package with no test files
				pkgsNoTest++
				delete(pkgOut, e.Package)
			} else if top {
				tests, skipped = tests+1, skipped+1
			}
		case "fail":
			if e.Test == "" {
				fmt.Printf("  FAIL %s\n", e.Package)
				for _, line := range pkgOut[e.Package] { // dump detail for the failing package
					fmt.Print(line)
				}
				delete(pkgOut, e.Package)
			} else if top {
				tests, failed = tests+1, failed+1
				failedNames = append(failedNames, e.Package+"."+e.Test)
			}
		}
	}
	waitErr := cmd.Wait()

	fmt.Printf("  %d tests: %d passed, %d failed, %d skipped (%d packages had no tests)\n",
		tests, passed, failed, skipped, pkgsNoTest)
	if len(failedNames) > 0 {
		fmt.Fprintf(os.Stderr, "  failed: %s\n", strings.Join(failedNames, ", "))
	}
	if waitErr != nil {
		return waitErr
	}
	if tests == 0 {
		return fmt.Errorf("no tests were discovered in %s", strings.Join(goPkgs, " "))
	}
	return nil
}

// instructionBudget fails when an instruction file is over its line budget
// (IN-3): the root AGENTS.md under 200 lines, any nested one under 150.
func instructionBudget() error {
	var over []string
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "public", "tmp":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "AGENTS.md" {
			return nil
		}
		n, err := lineCount(p)
		if err != nil {
			return err
		}
		limit := 150
		if filepath.ToSlash(p) == "AGENTS.md" {
			limit = 200
		}
		if n > limit {
			over = append(over, fmt.Sprintf("  %s (%d lines, limit %d)", filepath.ToSlash(p), n, limit))
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(over) > 0 {
		return fmt.Errorf("instruction files over budget (IN-3):\n%s", strings.Join(over, "\n"))
	}
	return nil
}

var numberedDocPattern = regexp.MustCompile(`^(\d{4})-.+\.md$`)

// adrConsistency enforces the ADR/evidence numbering invariants (DC-2): ADR
// numbers are unique and run contiguously from 0001, evidence numbers are
// unique, and every evidence record points at an existing ADR. It exists
// because a duplicate ADR number slipped in once; the build now names the
// offending files instead of leaving the collision to a reader.
func adrConsistency() error {
	adrNums, err := numberedDocs("docs/adr")
	if err != nil {
		return err
	}
	evNums, err := numberedDocs("docs/evidence")
	if err != nil {
		return err
	}
	var problems []string
	maxADR := 0
	for n, files := range adrNums {
		if len(files) > 1 {
			problems = append(problems, fmt.Sprintf("  ADR number %04d is reused by: %s", n, strings.Join(files, ", ")))
		}
		if n > maxADR {
			maxADR = n
		}
	}
	for n := 1; n <= maxADR; n++ {
		if _, ok := adrNums[n]; !ok {
			problems = append(problems, fmt.Sprintf("  ADR number %04d is missing (numbers run contiguously from 0001)", n))
		}
	}
	for n, files := range evNums {
		if len(files) > 1 {
			problems = append(problems, fmt.Sprintf("  evidence number %04d is reused by: %s", n, strings.Join(files, ", ")))
		}
		if _, ok := adrNums[n]; !ok {
			problems = append(problems, fmt.Sprintf("  evidence record %04d (%s) has no matching ADR in docs/adr", n, files[0]))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("ADR/evidence numbering is inconsistent (DC-2); fix the files below:\n%s", strings.Join(problems, "\n"))
	}
	return nil
}

// aiTells are the mechanical "AI code-generation" markers AGENTS.md bans from
// comments: an audit trail belongs in the PR, not the source. Kept deliberately
// narrow (issue-closing phrases and audit/checklist citations) so it does not
// fire on legitimate "why" comments; the semantic tells stay a review concern.
var aiTells = []struct {
	re  *regexp.Regexp
	msg string
}{
	{regexp.MustCompile(`(?i)\b(fix(es|ed)?|close[sd]?|resolve[sd]?)\s+#\d+`), "issue-closing reference — put it in the PR or commit, not a code comment"},
	{regexp.MustCompile(`(?i)\b(audit|checklist)\s+item\b`), "audit-trail citation — state the reasoning plainly instead"},
}

// aiHygiene fails when a Go comment under cmd/ or internal/ carries one of the
// banned audit-trail markers (AGENTS.md "AI Code Generation Hygiene"). It parses
// comments so matches in string literals or code are not flagged, and names the
// file, line, and offending text so the fix is obvious.
func aiHygiene() error {
	var findings []string
	for _, root := range goDirs {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			for _, group := range file.Comments {
				for _, comment := range group.List {
					for _, tell := range aiTells {
						if tell.re.MatchString(comment.Text) {
							line := fset.Position(comment.Pos()).Line
							text := strings.TrimSpace(strings.Trim(comment.Text, "/*"))
							findings = append(findings, fmt.Sprintf("  %s:%d: %s\n    %q", filepath.ToSlash(p), line, tell.msg, text))
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if len(findings) > 0 {
		sort.Strings(findings)
		return fmt.Errorf("AI code-generation hygiene (AGENTS.md); remove these from comments:\n%s", strings.Join(findings, "\n"))
	}
	return nil
}

// numberedDocs maps each NNNN prefix in dir to the NNNN-slug.md files that use
// it; README.md and other non-matching names are ignored.
func numberedDocs(dir string) (map[int][]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	nums := map[int][]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := numberedDocPattern.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		nums[n] = append(nums[n], e.Name())
	}
	return nums, nil
}

// lineCount returns the number of newlines in a file.
func lineCount(p string) (int, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	return bytes.Count(b, []byte{'\n'}), nil
}

// protectedBranches must never be edited or committed to directly; work goes on
// a branch cut from them (CONTRIBUTING.md Ground rules).
var protectedBranches = map[string]bool{"master": true, "main": true}

// onProtectedBranchWithChanges decides whether the branch guard fires: a
// protected branch carrying tracked changes, unless an explicit override is set.
// Kept pure so the decision is unit-tested without a git checkout.
func onProtectedBranchWithChanges(branch string, dirty, override bool) bool {
	if override {
		return false
	}
	return protectedBranches[branch] && dirty
}

// branchGuard enforces "master is protected" (CONTRIBUTING.md Ground rules): it
// fails when HEAD is a protected branch and the working tree carries tracked
// changes — someone editing or committing directly on master instead of a
// feature branch, which is how unrelated work gets swept into the wrong diff. It
// is a no-op outside a git checkout (a release tarball) and on a clean tree (a
// fresh checkout or a post-merge CI run), so it only fires on the mistake it
// guards. Set POSTERNPROXY_ALLOW_MASTER=1 for a deliberate, rare exception.
func branchGuard() error {
	override := os.Getenv("POSTERNPROXY_ALLOW_MASTER") != ""
	out, err := exec.Command("git", "rev-parse", "--abbrev-ref", "HEAD").Output()
	if err != nil {
		return nil // not a git checkout — nothing to guard
	}
	branch := strings.TrimSpace(string(out))
	status, err := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output()
	if err != nil {
		return nil
	}
	dirty := len(bytes.TrimSpace(status)) > 0
	if !onProtectedBranchWithChanges(branch, dirty, override) {
		return nil
	}
	return fmt.Errorf("working directly on protected branch %q (CONTRIBUTING.md Ground rules).\n"+
		"Move the work onto a branch, then re-run the gate:\n"+
		"  git switch -c <feature-branch>\n"+
		"Set POSTERNPROXY_ALLOW_MASTER=1 only for a deliberate exception.", branch)
}

// fileSizeCheck fails when a non-test Go file exceeds maxFileLines.
func fileSizeCheck() error {
	var over []string
	for _, root := range goDirs {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if n := bytes.Count(b, []byte{'\n'}); n > maxFileLines {
				over = append(over, fmt.Sprintf("  %s (%d lines)", filepath.ToSlash(p), n))
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if len(over) > 0 {
		return fmt.Errorf("Go files over %d lines:\n%s", maxFileLines, strings.Join(over, "\n"))
	}
	return nil
}
