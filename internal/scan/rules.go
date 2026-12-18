package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Tripathi-Nishant/wemakedevhackathon/rules"
	"gopkg.in/yaml.v3"
)

type Rule struct {
	ID        string   `yaml:"id"`
	Title     string   `yaml:"title"`
	Severity  Severity `yaml:"severity"`
	Pattern   string   `yaml:"pattern"`
	AppliesTo []string `yaml:"applies_to"`
	Message   string   `yaml:"message"`
	Tags      []string `yaml:"tags"`
}

type ruleFile struct {
	Rules []Rule `yaml:"rules"`
}

type CompiledRule struct {
	Rule
	Re *regexp.Regexp
}

func LoadRules(rulesDir string) ([]CompiledRule, error) {
	var fsys fs.FS
	if rulesDir != "" {
		fsys = os.DirFS(rulesDir)
	} else {
		fsys = rules.DefaultFS
	}

	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read rules dir: %w", err)
	}

	var compiled []CompiledRule
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yaml") && !strings.HasSuffix(e.Name(), ".yml")) {
			continue
		}
		data, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, fmt.Errorf("read rule file %s: %w", e.Name(), err)
		}
		var rf ruleFile
		if err := yaml.Unmarshal(data, &rf); err != nil {
			return nil, fmt.Errorf("parse rule file %s: %w", e.Name(), err)
		}
		for _, r := range rf.Rules {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("compile rule %s: %w", r.ID, err)
			}
			compiled = append(compiled, CompiledRule{Rule: r, Re: re})
		}
	}
	return compiled, nil
}

func matchesAppliesTo(file string, globs []string) bool {
	if len(globs) == 0 {
		return true
	}
	base := filepath.Base(file)
	for _, g := range globs {
		if ok, _ := filepath.Match(g, base); ok {
			return true
		}
		if ok, _ := filepath.Match(g, file); ok {
			return true
		}
	}
	return false
}

func matchRules(file, content string, rules []CompiledRule) []Finding {
	var findings []Finding
	for _, r := range rules {
		if !matchesAppliesTo(file, r.AppliesTo) {
			continue
		}
		locs := r.Re.FindAllStringIndex(content, -1)
		for _, loc := range locs {
			line, col := offsetToLineCol(content, loc[0])
			findings = append(findings, Finding{
				RuleID:   r.ID,
				Severity: r.Severity,
				File:     file,
				Line:     line,
				Column:   col,
				Message:  r.Message,
				Evidence: makeVisible(content[loc[0]:loc[1]], 120),
			})
		}
	}
	return findings
}
