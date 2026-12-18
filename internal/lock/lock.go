package lock

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Tripathi-Nishant/wemakedevhackathon/internal/scan"
)

const DefaultLockfile = "tripwire.lock.json"

type Lockfile struct {
	Version int                  `json:"version"`
	Skills  map[string]SkillLock `json:"skills"`
	MCP     map[string]string    `json:"mcp,omitempty"`
}

type SkillLock struct {
	Source              string            `json:"source"`
	PinnedAt            string            `json:"pinnedAt"`
	TreeHash            string            `json:"treeHash"`
	Files               map[string]string `json:"files"`
	FindingsAtPin       scan.Summary      `json:"findingsAtPin"`
	FindingFingerprints []string          `json:"findingFingerprints,omitempty"`
}

type DiffResult struct {
	SkillID          string
	Drifted          bool
	RugPullSuspected bool
	Added            []string
	Removed          []string
	Modified         []string
	TextDiff         string
	NewFindings      []scan.Finding
}

func Load(path string) (*Lockfile, error) {
	if path == "" {
		path = DefaultLockfile
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &Lockfile{Version: 1, Skills: map[string]SkillLock{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var lf Lockfile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, err
	}
	if lf.Skills == nil {
		lf.Skills = map[string]SkillLock{}
	}
	return &lf, nil
}

func Save(path string, lf *Lockfile) error {
	if path == "" {
		path = DefaultLockfile
	}
	if lf.Version == 0 {
		lf.Version = 1
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func HashBytesNormalized(data []byte) string {
	norm := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(norm)
	return fmt.Sprintf("sha256:%x", sum)
}

func ComputeTree(dir string) (string, map[string]string, error) {
	files := make(map[string]string)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == DefaultLockfile || rel == "skillwatch.lock.json" {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[rel] = HashBytesNormalized(data)
		return nil
	})
	if err != nil {
		return "", nil, err
	}

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s:%s\n", k, files[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return fmt.Sprintf("sha256:%x", sum), files, nil
}

func FindingFingerprint(f scan.Finding) string {
	normEv := strings.Join(strings.Fields(f.Evidence), " ")
	return fmt.Sprintf("%s|%s|%s", f.RuleID, filepath.ToSlash(f.File), normEv)
}

func PinDir(skillID, source, dir string, findings []scan.Finding) (SkillLock, error) {
	treeHash, files, err := ComputeTree(dir)
	if err != nil {
		return SkillLock{}, err
	}
	fps := make([]string, 0, len(findings))
	for _, f := range findings {
		fps = append(fps, FindingFingerprint(f))
	}
	sort.Strings(fps)
	return SkillLock{
		Source:              source,
		PinnedAt:            time.Now().UTC().Format(time.RFC3339),
		TreeHash:            treeHash,
		Files:               files,
		FindingsAtPin:       scan.Summarize(findings),
		FindingFingerprints: fps,
	}, nil
}

func DiffDir(skillID string, pinned SkillLock, dir string, currentFindings []scan.Finding) (DiffResult, error) {
	treeHash, curFiles, err := ComputeTree(dir)
	if err != nil {
		return DiffResult{}, err
	}

	res := DiffResult{SkillID: skillID}
	if treeHash != pinned.TreeHash {
		res.Drifted = true
	}

	for k, v := range curFiles {
		oldV, ok := pinned.Files[k]
		if !ok {
			res.Added = append(res.Added, k)
		} else if oldV != v {
			res.Modified = append(res.Modified, k)
		}
	}
	for k := range pinned.Files {
		if _, ok := curFiles[k]; !ok {
			res.Removed = append(res.Removed, k)
		}
	}
	sort.Strings(res.Added)
	sort.Strings(res.Removed)
	sort.Strings(res.Modified)

	oldFPs := make(map[string]bool, len(pinned.FindingFingerprints))
	for _, fp := range pinned.FindingFingerprints {
		oldFPs[fp] = true
	}
	for _, f := range currentFindings {
		if !oldFPs[FindingFingerprint(f)] {
			res.NewFindings = append(res.NewFindings, f)
		}
	}

	wasClean := pinned.FindingsAtPin.Critical == 0 && pinned.FindingsAtPin.High == 0
	for _, f := range res.NewFindings {
		if (wasClean && scan.SeverityAtOrAbove(f.Severity, scan.SeverityHigh)) ||
			strings.HasPrefix(f.RuleID, "unicode-") ||
			strings.HasPrefix(f.RuleID, "encoded-") {
			res.RugPullSuspected = true
			break
		}
	}

	return res, nil
}
