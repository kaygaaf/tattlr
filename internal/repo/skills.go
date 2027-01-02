package repo

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

func isSkillDoc(name string) bool {
	name = "/" + name
	return (strings.Contains(name, "/.claude/skills/") && path.Base(name) == "SKILL.md") ||
		(strings.Contains(name, "/.claude/commands/") && path.Ext(name) == ".md")
}

// skillFiles returns Markdown to read. For bundled programs only inspect
// names and modes, so even a large library never needs to be opened.
func skillFiles(tree fs.FS, dir string, res *Result) []string {
	var docs []string
	skills := map[string]bool{}
	var assets []string
	for _, base := range []string{".claude/commands", ".claude/skills"} {
		err := fs.WalkDir(tree, base, func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				if name != base || !os.IsNotExist(err) {
					res.Warnings = append(res.Warnings, err.Error())
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("%s is a symlink, skipped", name))
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if isSkillDoc(name) {
				docs = append(docs, name)
				if base == ".claude/skills" && d.Type().IsRegular() {
					skills[path.Dir(name)] = true
				}
				return nil
			}
			if base != ".claude/skills" || !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				res.Warnings = append(res.Warnings, err.Error())
				return nil
			}
			if info.Mode().Perm()&0111 != 0 || libraryOrProgram(name) {
				assets = append(assets, name)
			}
			return nil
		})
		if err != nil {
			res.Warnings = append(res.Warnings, err.Error())
		}
	}
	for _, name := range assets {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if skills[parent] {
				file := filepath.Join(dir, filepath.FromSlash(name))
				res.Files = append(res.Files, slashPath(file))
				res.Findings = append(res.Findings, finding(RuleSkillFile, file, 1, "Review this file before using the skill. Only its name and permissions were checked."))
				break
			}
		}
	}
	return docs
}

func libraryOrProgram(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".exe", ".dll", ".so", ".dylib", ".node":
		return true
	}
	return false
}

// An inline placeholder starts at the beginning of a line or after whitespace.
// Point at the source without copying commands or their arguments into reports.
var skillInline = regexp.MustCompile("(^|[[:space:]])!`[^`]+`")

func skillShell(file string, src []byte) []Finding {
	var out []Finding
	fence := 0
	for i, line := range strings.Split(string(src), "\n") {
		trimmed := strings.TrimSpace(line)
		if fence != 0 {
			if trimmed == "```" {
				if i > fence {
					out = append(out, finding(RuleSkillShell, file, fence, "Claude Code can run this shell block before sending the prompt to the model."))
				}
				fence = 0
			}
			continue
		}
		if trimmed == "```!" {
			fence = i + 1
			continue
		}
		if skillInline.MatchString(line) {
			out = append(out, finding(RuleSkillShell, file, i+1, "Claude Code can run an inline shell command on this line when loading the prompt."))
		}
	}
	return out
}
