package repo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kaygaaf/tattlr/internal/rules"
)

func skillFixture(t *testing.T, dir, name, body string) string {
	t.Helper()
	file := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestSkillShell(t *testing.T) {
	dir := t.TempDir()
	skill := skillFixture(t, dir, ".claude/skills/example/SKILL.md", "# Demo\r\n\r\nResult: !`echo demo`\r\n")
	command := skillFixture(t, dir, ".claude/commands/show.md", "Example\n```!\necho first\necho second\n```\n")
	skillFixture(t, dir, ".claude/skills/plain/SKILL.md", "Read `go test`.\nKEY=!`echo literal`\n```sh\necho example\n```\n")
	skillFixture(t, dir, ".claude/skills/example/notes.md", "!`echo ignored`")
	skillFixture(t, dir, "docs/SKILL.md", "!`echo ignored`")
	res, err := Check(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 || len(res.Files) != 3 || len(res.Findings) != 2 {
		t.Fatalf("%+v", res)
	}
	for i, file := range []string{command, skill} {
		f := res.Findings[i]
		if f.Rule != "repo-skill-shell" || f.File != filepath.ToSlash(file) || f.Line != i+2 || f.Severity != rules.High || strings.Contains(f.Detail, "echo") {
			t.Errorf("%+v", f)
		}
	}
	single, err := Check(skill)
	if err != nil || len(single.Findings) != 1 || single.Findings[0] != res.Findings[1] {
		t.Fatalf("single skill: %+v %v", single, err)
	}
}

func TestSkillFiles(t *testing.T) {
	dir := t.TempDir()
	skillFixture(t, dir, ".claude/skills/demo/SKILL.md", "# Demo\n")
	lib := skillFixture(t, dir, ".claude/skills/demo/lib/example.DLL", strings.Repeat("x", 1<<20+1))
	tool := skillFixture(t, dir, ".claude/skills/demo/bin/example.exe", "fixture")
	if runtime.GOOS != "windows" {
		tool = skillFixture(t, dir, ".claude/skills/demo/bin/helper", "fixture")
		if err := os.Chmod(tool, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Check(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := 2
	if runtime.GOOS != "windows" {
		want++
	}
	if len(res.Findings) != want || len(res.Warnings) > 0 {
		t.Fatalf("%+v", res)
	}
	seen := map[string]bool{}
	for _, f := range res.Findings {
		if f.Rule != "repo-skill-file" || f.Severity != rules.Medium {
			t.Errorf("%+v", f)
		}
		seen[f.File] = true
	}
	if !seen[filepath.ToSlash(lib)] || !seen[filepath.ToSlash(tool)] {
		t.Fatalf("%+v", seen)
	}
}

func TestSkillSymlinks(t *testing.T) {
	for _, name := range []string{".claude", ".claude/skills", ".claude/skills/demo", ".claude/skills/demo/SKILL.md"} {
		t.Run(name, func(t *testing.T) {
			dir, outside := t.TempDir(), t.TempDir()
			skillFixture(t, outside, ".claude/skills/demo/SKILL.md", "!`echo outside`\n")
			skillFixture(t, outside, ".claude/settings.json", "{}")
			link := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(outside, filepath.FromSlash(name)), link); err != nil {
				t.Skip(err)
			}
			single, err := Check(link)
			if err != nil || len(single.Files) != 0 || len(single.Warnings) == 0 {
				t.Fatalf("explicit symlink: %+v %v", single, err)
			}
			res, err := Check(dir)
			if err != nil || len(res.Files) != 0 || len(res.Findings) != 0 || len(res.Warnings) == 0 {
				t.Fatalf("symlink: %+v %v", res, err)
			}
		})
	}
}

func TestSkillLimits(t *testing.T) {
	dir := t.TempDir()
	skillFixture(t, dir, ".claude/skills/large/SKILL.md", strings.Repeat("x", 1<<20)+"\n!`echo demo`")
	skillFixture(t, dir, ".claude/skills/unrelated/example.dll", "fixture")
	skillFixture(t, dir, ".claude/commands/test.md", "plain text\n```sh\necho demo\n```\n")
	res, err := Check(dir)
	if err != nil || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "over 1MB") || len(res.Files) != 1 || len(res.Findings) != 0 {
		t.Fatalf("unexpected coverage: %+v %v", res, err)
	}
}

func TestSkillDoesNotRun(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	skillFixture(t, dir, ".claude/skills/example/SKILL.md", "!`echo demo > marker`\n")
	res, err := Check(".")
	if err != nil || len(res.Findings) != 1 || res.Findings[0].Line != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := os.Stat("marker"); !os.IsNotExist(err) {
		t.Fatalf("marker should not exist: %v", err)
	}
}
