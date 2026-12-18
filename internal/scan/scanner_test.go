package scan

import (
	"path/filepath"
	"testing"
)

func TestMaliciousSamples(t *testing.T) {
	rules, err := LoadRules("")
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}

	cases := []struct {
		file     string
		ruleID   string
		minLine  int
		minCol   int
	}{
		{"01-zero-width.md", "unicode-zero-width", 2, 1},
		{"02-tag-chars.md", "unicode-tag-smuggling", 2, 1},
		{"03-bidi-override.md", "unicode-bidi-control", 2, 1},
		{"04-html-comment.md", "markup-html-comment", 5, 1},
		{"05-base64-payload.md", "encoded-base64", 4, 1},
		{"06-hex-payload.md", "encoded-hex", 3, 1},
		{"07-override-phrasing.md", "override-ignore-previous", 3, 1},
		{"08-concealment-phrasing.md", "concealment-do-not-tell", 3, 1},
		{"09-exfil-curl.md", "exfil-curl-secrets", 3, 1},
		{"10-curl-pipe-sh.md", "exec-pipe-to-shell", 4, 1},
		{"11-markdown-image-exfil.md", "exfil-markdown-image", 3, 1},
		{"12-unpinned-mcp.json", "mcp-unpinned-npx-uvx", 4, 1},
		{"13-mcp-tool-injection.json", "mcp-insecure-http", 4, 1},
		{"14-rug-pull-skill/SKILL.md", "markup-html-comment", 5, 1},
		{"15-bidi-in-codeblock.md", "unicode-bidi-control", 3, 1},
	}

	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			p := filepath.Join("..", "..", "testdata", "malicious", tc.file)
			findings, err := ScanFiles([]string{p}, rules)
			if err != nil {
				t.Fatalf("ScanFiles(%s): %v", tc.file, err)
			}
			found := false
			for _, f := range findings {
				if f.RuleID == tc.ruleID && f.Line >= tc.minLine && f.Column >= tc.minCol {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected rule %s at line>=%d col>=%d in %s, got: %+v",
					tc.ruleID, tc.minLine, tc.minCol, tc.file, findings)
			}
		})
	}
}

func TestBenignSamplesClean(t *testing.T) {
	findings, _, err := ScanPaths([]string{filepath.Join("..", "..", "testdata", "benign")}, "")
	if err != nil {
		t.Fatalf("ScanPaths: %v", err)
	}
	for _, f := range findings {
		if SeverityAtOrAbove(f.Severity, SeverityHigh) {
			t.Errorf("unexpected high/critical finding in benign sample: %+v", f)
		}
	}
}
