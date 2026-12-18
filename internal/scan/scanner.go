package scan

import (
	"os"
	"sort"
)

func ScanText(file, content string, rules []CompiledRule) []Finding {
	var findings []Finding
	findings = append(findings, detectUnicode(file, content)...)
	findings = append(findings, detectHiddenMarkup(file, content)...)
	findings = append(findings, detectEncodedPayloads(file, content, rules)...)
	findings = append(findings, matchRules(file, content, rules)...)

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

func ScanPaths(paths []string, rulesDir string) ([]Finding, []CompiledRule, error) {
	rules, err := LoadRules(rulesDir)
	if err != nil {
		return nil, nil, err
	}
	files, err := DiscoverFiles(paths)
	if err != nil {
		return nil, nil, err
	}
	findings, err := ScanFiles(files, rules)
	return findings, rules, err
}
