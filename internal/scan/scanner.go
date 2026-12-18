package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var reInlineIgnore = regexp.MustCompile(`tripwire:ignore\s+([a-zA-Z0-9_-]+)\s+reason="[^"]+"\s+expires="(\d{4}-\d{2}-\d{2})"`)

func isSuppressed(content string, line int, ruleID string) bool {
	lines := strings.Split(content, "\n")
	if line < 1 || line > len(lines) {
		return false
	}
	check := lines[line-1]
	if line > 1 {
		check += "\n" + lines[line-2]
	}
	for _, m := range reInlineIgnore.FindAllStringSubmatch(check, -1) {
		if m[1] == ruleID {
			if exp, err := time.Parse("2006-01-02", m[2]); err == nil && time.Now().Before(exp) {
				return true
			}
		}
	}
	return false
}

func ScanText(file, content string, rules []CompiledRule) []Finding {
	var findings []Finding
	findings = append(findings, detectUnicode(file, content)...)
	findings = append(findings, detectHiddenMarkup(file, content)...)
	findings = append(findings, detectEncodedPayloads(file, content, rules)...)
	findings = append(findings, matchRules(file, content, rules)...)

	var active []Finding
	for _, f := range findings {
		if !isSuppressed(content, f.Line, f.RuleID) {
			active = append(active, f)
		}
	}
	findings = active

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].Column != findings[j].Column {
			return findings[i].Column < findings[j].Column
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	return findings
}

func ScanFiles(files []string, rules []CompiledRule) ([]Finding, error) {
	var all []Finding
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		all = append(all, ScanText(f, string(data), rules)...)
	}
	return all, nil
}

func loadIgnorePatterns() []string {
	data, err := os.ReadFile(".tripwireignore")
	if err != nil {
		return nil
	}
	var patterns []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			patterns = append(patterns, filepath.ToSlash(line))
		}
	}
	return patterns
}

func isIgnored(file string, patterns []string) bool {
	slash := filepath.ToSlash(file)
	for _, p := range patterns {
		if ok, _ := filepath.Match(p, slash); ok {
			return true
		}
		if strings.HasPrefix(slash, strings.TrimSuffix(p, "/")+"/") || slash == p {
			return true
		}
	}
	return false
}

func ScanPaths(paths []string, rulesDir string) ([]Finding, []CompiledRule, error) {
	rules, err := LoadRules(rulesDir)
	if err != nil {
		return nil, nil, err
	}
	files, err := DiscoverFiles(paths)
	if err != nil {
		return nil, nil, err
	}
	ignores := loadIgnorePatterns()
	var filtered []string
	for _, f := range files {
		if !isIgnored(f, ignores) {
			filtered = append(filtered, f)
		}
	}
	findings, err := ScanFiles(filtered, rules)
	return findings, rules, err
}
