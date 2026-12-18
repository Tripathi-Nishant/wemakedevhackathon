package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/fetch"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/hook"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/lock"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/sarif"
	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/scan"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var code int
	switch sub {
	case "scan":
		code = runScan(args)
	case "scan-url":
		code = runScanURL(args)
	case "pin":
		code = runPin(args)
	case "verify":
		code = runVerify(args)
	case "diff":
		code = runDiff(args)
	case "login":
		code = runLogin(args)
	case "watch":
		code = runWatch(args)
	case "hook":
		code = runHook(args)
	case "fix":
		code = runFix(args)
	case "score":
		code = runScore(args)
	case "install":
		code = runInstall(args)
	case "-h", "--help", "help":
		usage()
		code = 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", sub)
		usage()
		code = 2
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintln(os.Stderr, `tripwire - scanner, rug-pull detector, and policy service for agent files

Usage:
  tripwire scan [paths...] [--format text|json|sarif] [--fail-on <severity>] [--rules <dir>] [--policy <file>]
  tripwire scan-url <url> [--fail-on <severity>] [--pin]
  tripwire pin <path|url>
  tripwire verify
  tripwire diff <path|url>`)
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	format := fs.String("format", "text", "output format: text, json, sarif")
	failOn := fs.String("fail-on", "high", "minimum severity to fail: critical, high, medium, low, info")
	rulesDir := fs.String("rules", "", "override rules directory")
	staged := fs.Bool("staged", false, "scan only git staged files (for pre-commit hook)")
	baseline := fs.String("baseline", "", "baseline JSON file of accepted finding fingerprints")
	_ = fs.String("policy", "", "local policy file (used in later checkpoints)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	paths := fs.Args()
	if *staged {
		out, err := exec.Command("git", "diff", "--cached", "--name-only", "--diff-filter=ACM").Output()
		if err != nil {
			fmt.Fprintf(os.Stderr, "git staged error: %v\n", err)
			return 2
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(line) != "" {
				paths = append(paths, strings.TrimSpace(line))
			}
		}
		if len(paths) == 0 {
			fmt.Println("No staged files to scan.")
			return 0
		}
	} else if len(paths) == 0 {
		paths = []string{"."}
	}

	findings, rules, err := scan.ScanPaths(paths, *rulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
	}

	if *baseline != "" {
		if bData, err := os.ReadFile(*baseline); err == nil {
			var accepted map[string]bool
			if json.Unmarshal(bData, &accepted) == nil {
				var filtered []scan.Finding
				for _, f := range findings {
					if !accepted[lock.FindingFingerprint(f)] {
						filtered = append(filtered, f)
					}
				}
				findings = filtered
			}
		}
	}

	switch strings.ToLower(*format) {
	case "text":
		if len(findings) == 0 {
			fmt.Println("No findings.")
		} else {
			for _, f := range findings {
				fmt.Printf("[%s] %s:%d:%d %s - %s (evidence: %s)\n",
					strings.ToUpper(string(f.Severity)), f.File, f.Line, f.Column, f.RuleID, f.Message, f.Evidence)
			}
		}
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"findings": findings,
			"summary":  scan.Summarize(findings),
		}); err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			return 2
		}
	case "sarif":
		if err := sarif.Write(os.Stdout, findings, rules); err != nil {
			fmt.Fprintf(os.Stderr, "sarif error: %v\n", err)
			return 2
		}
	default:
		fmt.Fprintf(os.Stderr, "unsupported format: %s\n", *format)
		return 2
	}

	threshold := scan.Severity(strings.ToLower(*failOn))
	for _, f := range findings {
		if scan.SeverityAtOrAbove(f.Severity, threshold) {
			return 1
		}
	}
	return 0
}

func runScanURL(args []string) int {
	fs := flag.NewFlagSet("scan-url", flag.ContinueOnError)
	failOn := fs.String("fail-on", "high", "minimum severity to fail")
	doPin := fs.Bool("pin", false, "pin skill if clean")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: tripwire scan-url <url> [--fail-on <severity>] [--pin]")
		return 2
	}
	rawURL := fs.Arg(0)
	tmp, err := os.MkdirTemp("", "tripwire-scan-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "temp dir error: %v\n", err)
		return 2
	}
	defer os.RemoveAll(tmp)

	if err := fetch.FetchToDir(rawURL, tmp); err != nil {
		fmt.Fprintf(os.Stderr, "fetch error: %v\n", err)
		return 2
	}

	findings, _, err := scan.ScanPaths([]string{tmp}, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
	}

	for _, f := range findings {
		fmt.Printf("[%s] %s:%d:%d %s - %s (evidence: %s)\n",
			strings.ToUpper(string(f.Severity)), f.File, f.Line, f.Column, f.RuleID, f.Message, f.Evidence)
	}

	threshold := scan.Severity(strings.ToLower(*failOn))
	for _, f := range findings {
		if scan.SeverityAtOrAbove(f.Severity, threshold) {
			return 1
		}
	}

	if *doPin {
		if err := pinTarget(rawURL, tmp, rawURL, findings); err != nil {
			fmt.Fprintf(os.Stderr, "pin error: %v\n", err)
			return 2
		}
		fmt.Printf("Pinned %s to %s\n", rawURL, lock.DefaultLockfile)
	}
	return 0
}

func pinTarget(skillID, dir, source string, findings []scan.Finding) error {
	lf, err := lock.Load(lock.DefaultLockfile)
	if err != nil {
		return err
	}
	entry, err := lock.PinDir(skillID, source, dir, findings)
	if err != nil {
		return err
	}
	lf.Skills[skillID] = entry
	return lock.Save(lock.DefaultLockfile, lf)
}

func runPin(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: tripwire pin <path|url>")
		return 2
	}
	target := args[0]
	dir := target
	if strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://") {
		tmp, err := os.MkdirTemp("", "tripwire-pin-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "temp dir error: %v\n", err)
			return 2
		}
		defer os.RemoveAll(tmp)
		if err := fetch.FetchToDir(target, tmp); err != nil {
			fmt.Fprintf(os.Stderr, "fetch error: %v\n", err)
			return 2
		}
		dir = tmp
	}

	findings, _, err := scan.ScanPaths([]string{dir}, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
	}
	skillID := filepath.ToSlash(filepath.Clean(target))
	if err := pinTarget(skillID, dir, target, findings); err != nil {
		fmt.Fprintf(os.Stderr, "pin error: %v\n", err)
		return 2
	}
	fmt.Printf("Pinned %s\n", skillID)
	return 0
}

func runVerify(args []string) int {
	lf, err := lock.Load(lock.DefaultLockfile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lockfile error: %v\n", err)
		return 2
	}
	if len(lf.Skills) == 0 {
		fmt.Println("No pinned skills in lockfile.")
		return 0
	}

	exitCode := 0
	for id, entry := range lf.Skills {
		dir := id
		var cleanup func()
		if strings.HasPrefix(entry.Source, "https://") {
			tmp, err := os.MkdirTemp("", "tripwire-verify-*")
			if err != nil {
				fmt.Fprintf(os.Stderr, "temp dir error: %v\n", err)
				return 2
			}
			cleanup = func() { os.RemoveAll(tmp) }
			if err := fetch.FetchToDir(entry.Source, tmp); err != nil {
				cleanup()
				fmt.Fprintf(os.Stderr, "fetch %s error: %v\n", id, err)
				return 2
			}
			dir = tmp
		}

		findings, _, err := scan.ScanPaths([]string{dir}, "")
		if err != nil {
			if cleanup != nil {
				cleanup()
			}
			fmt.Fprintf(os.Stderr, "scan %s error: %v\n", id, err)
			return 2
		}
		res, err := lock.DiffDir(id, entry, dir, findings)
		if cleanup != nil {
			cleanup()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "diff %s error: %v\n", id, err)
			return 2
		}

		if res.RugPullSuspected {
			fmt.Printf("RUG-PULL SUSPECTED: %s\n", id)
			for _, f := range res.NewFindings {
				fmt.Printf("  [%s] %s:%d:%d %s - %s\n",
					strings.ToUpper(string(f.Severity)), f.File, f.Line, f.Column, f.RuleID, f.Message)
			}
			exitCode = 1
		} else if res.Drifted {
			fmt.Printf("DRIFT DETECTED: %s (added=%v modified=%v removed=%v)\n",
				id, res.Added, res.Modified, res.Removed)
			exitCode = 1
		} else {
			fmt.Printf("OK: %s\n", id)
		}
	}
	return exitCode
}

func runDiff(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: tripwire diff <path|url>")
		return 2
	}
	target := args[0]
	lf, err := lock.Load(lock.DefaultLockfile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lockfile error: %v\n", err)
		return 2
	}
	id := filepath.ToSlash(filepath.Clean(target))
	entry, ok := lf.Skills[id]
	if !ok {
		fmt.Fprintf(os.Stderr, "skill %q is not pinned in %s\n", id, lock.DefaultLockfile)
		return 2
	}

	dir := target
	if strings.HasPrefix(target, "https://") {
		tmp, err := os.MkdirTemp("", "tripwire-diff-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "temp dir error: %v\n", err)
			return 2
		}
		defer os.RemoveAll(tmp)
		if err := fetch.FetchToDir(target, tmp); err != nil {
			fmt.Fprintf(os.Stderr, "fetch error: %v\n", err)
			return 2
		}
		dir = tmp
	}

	findings, _, err := scan.ScanPaths([]string{dir}, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
	}
	res, err := lock.DiffDir(id, entry, dir, findings)
	if err != nil {
		fmt.Fprintf(os.Stderr, "diff error: %v\n", err)
		return 2
	}

	fmt.Printf("Skill: %s\nDrifted: %v\nRugPullSuspected: %v\nAdded: %v\nModified: %v\nRemoved: %v\n",
		id, res.Drifted, res.RugPullSuspected, res.Added, res.Modified, res.Removed)
	for _, f := range res.NewFindings {
		fmt.Printf("NEW [%s] %s:%d:%d %s - %s\n",
			strings.ToUpper(string(f.Severity)), f.File, f.Line, f.Column, f.RuleID, f.Message)
	}
	if res.Drifted || res.RugPullSuspected {
		return 1
	}
	return 0
}

type cliConfig struct {
	APIURL string `json:"apiUrl"`
	OrgID  string `json:"orgId"`
	APIKey string `json:"apiKey"`
}

func configPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".tripwire", "config.json")
}

func loadCLIConfig() (*cliConfig, error) {
	data, err := os.ReadFile(configPath())
	if err != nil {
		return nil, err
	}
	var c cliConfig
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func runLogin(args []string) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	apiURL := fs.String("api", "", "API Gateway URL")
	orgID := fs.String("org", "", "Organization ID")
	key := fs.String("key", "", "API Key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *apiURL == "" || *orgID == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "usage: tripwire login --api <url> --org <id> --key <key>")
		return 2
	}
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir error: %v\n", err)
		return 2
	}
	b, _ := json.MarshalIndent(cliConfig{
		APIURL: strings.TrimRight(*apiURL, "/"),
		OrgID:  *orgID,
		APIKey: *key,
	}, "", "  ")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write config error: %v\n", err)
		return 2
	}
	fmt.Printf("Saved credentials to %s\n", p)
	return 0
}

func runWatch(args []string) int {
	if len(args) < 2 || args[0] != "add" {
		fmt.Fprintln(os.Stderr, "usage: tripwire watch add <url>")
		return 2
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "not logged in (run tripwire login): %v\n", err)
		return 2
	}
	body, _ := json.Marshal(map[string]string{"sourceUrl": args[1]})
	req, _ := http.NewRequest(http.MethodPost, cfg.APIURL+"/v1/skills", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", cfg.APIKey)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request error: %v\n", err)
		return 2
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, "API error (%d): %s\n", resp.StatusCode, string(respBody))
		return 2
	}
	fmt.Println(string(respBody))
	return 0
}

func runHook(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: tripwire hook <session-start|post-tool-use|mcp-snapshot>")
		return 2
	}
	var apiURL, apiKey string
	if cfg, err := loadCLIConfig(); err == nil {
		apiURL = cfg.APIURL
		apiKey = cfg.APIKey
	}

	switch args[0] {
	case "session-start":
		code := runVerify(nil)
		if code != 0 {
			hook.SendAuditEvent(apiURL, apiKey, "drift", "high", "session-start verify detected drift or rug-pull")
		}
		return code

	case "post-tool-use":
		dec, blocked, err := hook.HandlePostToolUse(os.Stdin, apiURL, apiKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hook error: %v\n", err)
			return 2
		}
		if blocked {
			b, _ := json.Marshal(dec)
			fmt.Println(string(b))
			return 1
		}
		return 0

	case "mcp-snapshot":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: tripwire hook mcp-snapshot <command> [args...]")
			return 2
		}
		warnings, err := hook.SnapshotMCP(args[1], args[2:], lock.DefaultLockfile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp-snapshot error: %v\n", err)
			return 2
		}
		for _, w := range warnings {
			fmt.Println(w)
		}
		if len(warnings) > 0 {
			return 1
		}
		fmt.Println("MCP snapshot saved.")
		return 0

	case "install-precommit":
		hookPath := filepath.Join(".git", "hooks", "pre-commit")
		script := "#!/bin/sh\ntripwire scan --staged\n"
		if err := os.WriteFile(hookPath, []byte(script), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", hookPath, err)
			return 2
		}
		fmt.Printf("Installed pre-commit hook at %s\n", hookPath)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown hook event: %s\n", args[0])
		return 2
	}
}

func stripInvisible(s string) (string, int) {
	var b strings.Builder
	removed := 0
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200D) || r == 0x2060 || r == 0xFEFF ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
			(r >= 0xE0000 && r <= 0xE007F) || unicode.Is(unicode.Cf, r) {
			removed++
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), removed
}

func runFix(args []string) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "write cleaned content back to disk")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: tripwire fix [--apply] <file...>")
		return 2
	}
	for _, p := range fs.Args() {
		data, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", p, err)
			return 2
		}
		cleaned, removed := stripInvisible(string(data))
		if removed == 0 {
			fmt.Printf("%s: clean (0 invisible/bidi chars)\n", p)
			continue
		}
		fmt.Printf("%s: %d invisible/bidi chars stripped\n", p, removed)
		if *apply {
			if err := os.WriteFile(p, []byte(cleaned), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write %s: %v\n", p, err)
				return 2
			}
			fmt.Printf("%s: updated\n", p)
		}
	}
	return 0
}

func runScore(args []string) int {
	paths := args
	if len(paths) == 0 {
		paths = []string{"."}
	}
	findings, _, err := scan.ScanPaths(paths, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
	}
	sum := scan.Summarize(findings)
	secs := 600 - sum.Critical*180 - sum.High*90 - sum.Medium*30 - sum.Low*10
	if secs < 15 {
		secs = 15
	}
	fmt.Printf("TRIPWIRE RISK SCORE CARD\n")
	fmt.Printf("========================\n")
	fmt.Printf("Doomsday Clock : %d:%02d to midnight\n", secs/60, secs%60)
	fmt.Printf("Critical       : %d\n", sum.Critical)
	fmt.Printf("High           : %d\n", sum.High)
	fmt.Printf("Medium         : %d\n", sum.Medium)
	fmt.Printf("Low            : %d\n", sum.Low)
	return 0
}

func runInstall(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: tripwire install <url>")
		return 2
	}
	rawURL := args[0]
	name := filepath.Base(strings.TrimRight(rawURL, "/"))
	if name == "" || name == "." {
		name = "installed-skill"
	}
	dest := filepath.Join(".claude", "skills", name)
	if err := os.MkdirAll(dest, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir error: %v\n", err)
		return 2
	}
	if err := fetch.FetchToDir(rawURL, dest); err != nil {
		_ = os.RemoveAll(dest)
		fmt.Fprintf(os.Stderr, "fetch error: %v\n", err)
		return 2
	}
	findings, _, err := scan.ScanPaths([]string{dest}, "")
	if err != nil {
		_ = os.RemoveAll(dest)
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
	}
	for _, f := range findings {
		if scan.SeverityAtOrAbove(f.Severity, scan.SeverityHigh) {
			_ = os.RemoveAll(dest)
			fmt.Fprintf(os.Stderr, "BLOCKED install (%s): %s - %s\n", f.RuleID, f.File, f.Message)
			return 1
		}
	}
	if err := pinTarget(filepath.ToSlash(dest), dest, rawURL, findings); err != nil {
		fmt.Fprintf(os.Stderr, "pin error: %v\n", err)
		return 2
	}
	fmt.Printf("Installed and pinned %s -> %s\n", rawURL, dest)
	return 0
}
