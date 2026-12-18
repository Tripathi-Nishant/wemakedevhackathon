package scan

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var exactAgentFiles = map[string]bool{
	"AGENTS.md":               true,
	"CLAUDE.md":               true,
	"GEMINI.md":               true,
	".cursorrules":            true,
	".windsurfrules":          true,
	".clinerules":             true,
	".mcp.json":               true,
	"mcp.json":                true,
	"SKILL.md":                true,
	"copilot-instructions.md": true,
}

var skillExts = map[string]bool{
	".md":   true,
	".txt":  true,
	".yaml": true,
	".yml":  true,
	".json": true,
	".sh":   true,
	".bash": true,
	".py":   true,
	".js":   true,
	".ts":   true,
	".ps1":  true,
}

// DiscoverFiles finds agent files, MCP configs, and skill directories under the given roots.
func DiscoverFiles(roots []string) ([]string, error) {
	if len(roots) == 0 {
		roots = []string{"."}
	}
	seen := make(map[string]bool)
	var out []string

	addFile := func(p string) {
		clean := filepath.ToSlash(filepath.Clean(p))
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}

	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			addFile(root)
			continue
		}

		skillDirs := make(map[string]bool)
		// First pass: find SKILL.md directories.
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "SKILL.md" {
				skillDirs[filepath.Dir(p)] = true
			}
			return nil
		})

		// Second pass: collect matching files.
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}

			slash := filepath.ToSlash(p)
			base := d.Name()

			if exactAgentFiles[base] ||
				strings.Contains(slash, "/.cursor/rules/") ||
				strings.Contains(slash, "/.claude/") ||
				strings.HasSuffix(slash, ".github/copilot-instructions.md") ||
				strings.HasSuffix(slash, ".vscode/mcp.json") {
				addFile(p)
				return nil
			}

			// Check if inside a skill directory.
			dir := filepath.Dir(p)
			for sd := range skillDirs {
				if dir == sd || strings.HasPrefix(dir, sd+string(filepath.Separator)) {
					if skillExts[strings.ToLower(filepath.Ext(base))] {
						addFile(p)
						return nil
					}
				}
			}

			// If scanning a testdata or explicit non-root directory, include .md/.json/.yaml/.txt/.sh files.
			if filepath.Clean(root) != "." && skillExts[strings.ToLower(filepath.Ext(base))] {
				addFile(p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	sort.Strings(out)
	return out, nil
}
