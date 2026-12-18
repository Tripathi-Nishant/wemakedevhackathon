package sarif

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/scan"
)

type logDoc struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool    tool     `json:"tool"`
	Results []result `json:"results"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription message          `json:"shortDescription"`
	Properties       map[string]any   `json:"properties,omitempty"`
}

type result struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             message           `json:"message"`
	Locations           []location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type message struct {
	Text string `json:"text"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           region           `json:"region"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

func severityToLevel(s scan.Severity) string {
	switch s {
	case scan.SeverityCritical, scan.SeverityHigh:
		return "error"
	case scan.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func Write(w io.Writer, findings []scan.Finding, rules []scan.CompiledRule) error {
	ruleMap := make(map[string]sarifRule)
	for _, r := range rules {
		ruleMap[r.ID] = sarifRule{
			ID:               r.ID,
			ShortDescription: message{Text: r.Title},
			Properties:       map[string]any{"tags": r.Tags, "severity": string(r.Severity)},
		}
	}
	for _, f := range findings {
		if _, ok := ruleMap[f.RuleID]; !ok {
			ruleMap[f.RuleID] = sarifRule{
				ID:               f.RuleID,
				ShortDescription: message{Text: f.RuleID},
			}
		}
	}

	var sarifRules []sarifRule
	for _, r := range ruleMap {
		sarifRules = append(sarifRules, r)
	}

	results := make([]result, 0, len(findings))
	for _, f := range findings {
		fp := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s", f.RuleID, f.File, f.Evidence)))
		line := f.Line
		if line < 1 {
			line = 1
		}
		col := f.Column
		if col < 1 {
			col = 1
		}
		results = append(results, result{
			RuleID:  f.RuleID,
			Level:   severityToLevel(f.Severity),
			Message: message{Text: fmt.Sprintf("%s (evidence: %s)", f.Message, f.Evidence)},
			Locations: []location{{
				PhysicalLocation: physicalLocation{
					ArtifactLocation: artifactLocation{URI: f.File},
					Region:           region{StartLine: line, StartColumn: col},
				},
			}},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": fmt.Sprintf("%x", fp[:16]),
			},
		})
	}

	doc := logDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []run{{
			Tool: tool{Driver: driver{
				Name:           "tripwire",
				InformationURI: "https://github.com/Tripathi-Nishant/wemakedevhackathon",
				Rules:          sarifRules,
			}},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
