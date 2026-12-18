package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/fetch"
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
	_ = fs.String("policy", "", "local policy file (used in later checkpoints)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}

	findings, rules, err := scan.ScanPaths(paths, *rulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		return 2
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
