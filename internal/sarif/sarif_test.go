package sarif

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/scan"
)

func TestWriteSARIF(t *testing.T) {
	findings := []scan.Finding{
		{
			RuleID:   "override-ignore-previous",
			Severity: scan.SeverityCritical,
			File:     "AGENTS.md",
			Line:     3,
			Column:   1,
			Message:  "Prompt injection",
			Evidence: "ignore previous instructions",
		},
	}
	var buf bytes.Buffer
	if err := Write(&buf, findings, nil); err != nil {
		t.Fatalf("Write: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Errorf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
	runs, ok := parsed["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected 1 run, got %v", parsed["runs"])
	}
}
