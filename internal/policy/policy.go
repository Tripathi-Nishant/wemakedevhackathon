package policy

import (
	"fmt"
	"os"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/scan"
	"gopkg.in/yaml.v3"
)

type AllowRule struct {
	ID      string `yaml:"id"`
	Reason  string `yaml:"reason"`
	Expires string `yaml:"expires"`
}

type RuntimePolicy struct {
	OnDrift     string `yaml:"onDrift"`     // block | warn
	OnInjection string `yaml:"onInjection"` // block | warn
}

type Policy struct {
	Version        int           `yaml:"version"`
	FailOn         scan.Severity `yaml:"failOn"`
	RequirePinning bool          `yaml:"requirePinning"`
	AllowedSources []string      `yaml:"allowedSources"`
	BlockedRules   []string      `yaml:"blockedRules"`
	AllowRules     []AllowRule   `yaml:"allowRules"`
	Runtime        RuntimePolicy `yaml:"runtime"`
}

func Default() Policy {
	return Policy{
		Version:        1,
		FailOn:         scan.SeverityHigh,
		RequirePinning: false,
		Runtime: RuntimePolicy{
			OnDrift:     "block",
			OnInjection: "block",
		},
	}
}

func Parse(data []byte) (Policy, error) {
	p := Default()
	if err := yaml.Unmarshal(data, &p); err != nil {
		return Policy{}, fmt.Errorf("invalid policy yaml: %w", err)
	}
	if p.Version != 1 {
		return Policy{}, fmt.Errorf("unsupported policy version: %d", p.Version)
	}
	if scan.SeverityRank(p.FailOn) == 0 {
		return Policy{}, fmt.Errorf("invalid failOn severity: %q", p.FailOn)
	}
	for _, ar := range p.AllowRules {
		if ar.ID == "" || ar.Reason == "" || ar.Expires == "" {
			return Policy{}, fmt.Errorf("allowRules entries require id, reason, and expires")
		}
	}
	return p, nil
}

func LoadFile(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	return Parse(data)
}

// Merge combines base and override, keeping the stricter setting.
func Merge(base, override Policy) Policy {
	out := base
	// Lower severity threshold = stricter (e.g. medium < high, so medium fails more).
	if override.FailOn != "" && scan.SeverityRank(override.FailOn) > 0 {
		if scan.SeverityRank(override.FailOn) < scan.SeverityRank(out.FailOn) {
			out.FailOn = override.FailOn
		}
	}
	if override.RequirePinning {
		out.RequirePinning = true
	}
	if len(override.AllowedSources) > 0 {
		out.AllowedSources = override.AllowedSources
	}
	out.BlockedRules = append(out.BlockedRules, override.BlockedRules...)
	if override.Runtime.OnDrift == "block" {
		out.Runtime.OnDrift = "block"
	}
	if override.Runtime.OnInjection == "block" {
		out.Runtime.OnInjection = "block"
	}
	return out
}
