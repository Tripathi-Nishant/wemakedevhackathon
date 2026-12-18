package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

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
  tripwire scan [paths...] [--format text|json|sarif] [--fail-on <severity>] [--rules <dir>] [--policy <file>]`)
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
