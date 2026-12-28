package localscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// allowTestToken is a synthetic value matching the GitHub PAT pattern.
var allowTestToken = "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "f6G7h8"

const allowTestPattern = "github_personal_access_token"

func newAllowCommentScanner(t *testing.T, native, gitleaks bool) *Scanner {
	t.Helper()
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := scanner.Configure(ScanOptions{AllowComments: native, AllowGitleaksComments: gitleaks}); err != nil {
		t.Fatal(err)
	}
	return scanner
}

func TestAllowCommentsSuppressAnnotatedLines(t *testing.T) {
	tests := []struct {
		name, path, content string
		want                int
	}{
		{"go native", "a.go", "package a\n\nvar x = \"TOKEN\" // secure-kit:allow " + allowTestPattern + "\n", 0},
		{"go native with reason", "a.go", "package a\n\nvar x = \"TOKEN\" //secure-kit:allow " + allowTestPattern + " fixture\n", 0},
		{"go native other rule", "a.go", "package a\n\nvar x = \"TOKEN\" // secure-kit:allow generic_api_key\n", 1},
		{"go native missing rule", "a.go", "package a\n\nvar x = \"TOKEN\" // secure-kit:allow\n", 1},
		{"go native rule list", "a.go", "package a\n\nvar x = \"TOKEN\" // secure-kit:allow " + allowTestPattern + ",generic_api_key\n", 1},
		{"go gitleaks", "a.go", "package a\n\nvar x = \"TOKEN\" // gitleaks:allow\n", 0},
		{"go gitleaks suffix", "a.go", "package a\n\nvar x = \"TOKEN\" // gitleaks:allowed\n", 1},
		{"go gitleaks not first", "a.go", "package a\n\nvar x = \"TOKEN\" // fixture gitleaks:allow\n", 1},
		{"go marker in string", "a.go", "package a\n\nvar x = \"TOKEN // gitleaks:allow\"\n", 1},
		{"go marker in raw string", "a.go", "package a\n\nvar x = `\nTOKEN // gitleaks:allow\n`\n", 1},
		{"go block comment", "a.go", "package a\n\nvar x = \"TOKEN\" /* gitleaks:allow */\n", 1},
		{"go previous line", "a.go", "package a\n\n// gitleaks:allow\nvar x = \"TOKEN\"\n", 1},
		{"go line directive", "a.go", "package a\n\n//line other.go:100\nvar x = \"TOKEN\" // gitleaks:allow\n", 0},
		{"go crlf", "a.go", "package a\r\n\r\nvar x = \"TOKEN\" // gitleaks:allow\r\n", 0},
		{"go invalid source", "a.go", "package a\n\nvar x = \"TOKEN\" // gitleaks:allow\nvar y = \"\n", 1},
		{"jsonc", "a.jsonc", "{\n  \"k\": \"TOKEN\" // gitleaks:allow\n}\n", 0},
		{"jsonc in string", "a.jsonc", "{\n  \"k\": \"TOKEN // gitleaks:allow\"\n}\n", 1},
		{"jsonc block comment", "a.jsonc", "{\n  \"k\": \"TOKEN\" /* gitleaks:allow */\n}\n", 1},
		{"jsonc escaped newline", "a.jsonc", "{\"x\":\"TOKEN\\\ntail\", \"y\": 0 // gitleaks:allow\n}\n", 1},
		{"json unsupported", "a.json", "{\n  \"k\": \"TOKEN\" // gitleaks:allow\n}\n", 1},
		{"yaml", "a.yaml", "k: TOKEN # gitleaks:allow\n", 0},
		{"yaml quoted marker", "a.yml", "k: \"TOKEN # gitleaks:allow\"\n", 1},
		{"yaml block scalar", "a.yaml", "k: |\n  TOKEN # gitleaks:allow\n", 1},
		{"yaml anchor line", "a.yaml", "k: &fixture # gitleaks:allow\n  TOKEN\n", 1},
		{"python", "a.py", "x = \"TOKEN\"  # secure-kit:allow " + allowTestPattern + "\n", 0},
		{"python triple string", "a.py", "x = \"\"\"\nTOKEN # gitleaks:allow\n\"\"\"\n", 1},
		{"python f-string spec", "a.py", "x = f\"{y:#x} TOKEN\"  # gitleaks:allow\n", 0},
		{"python f-string marker", "a.py", "x = f\"TOKEN {'# gitleaks:allow'}\"\n", 1},
		{"python f-string escaped brace", "a.py", "x = rf\"\\{ \"TOKEN # gitleaks:allow\" }\"\n", 1},
		{"shell", "a.sh", "X=TOKEN # gitleaks:allow\n", 0},
		{"shell parameter expansion", "a.sh", "X=TOKEN${Y#gitleaks:allow}\n", 1},
		{"shell heredoc", "a.sh", "cat <<EOF\nTOKEN # gitleaks:allow\nEOF\n", 1},
		{"shell shebang", "script", "#!/usr/bin/env bash\nX=TOKEN # gitleaks:allow\n", 0},
		{"toml", "a.toml", "k = \"TOKEN\" # gitleaks:allow\n", 0},
		{"toml multiline string", "a.toml", "k = \"\"\"\nTOKEN # gitleaks:allow\n\"\"\"\n", 1},
		{"unsupported extension", "a.txt", "TOKEN # gitleaks:allow\n", 1},
	}
	scanner := newAllowCommentScanner(t, true, true)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := strings.ReplaceAll(tt.content, "TOKEN", allowTestToken)
			findings, _ := scanner.ScanContent(Fragment{FilePath: tt.path, Content: content}, nil)
			if got := countPattern(findings, allowTestPattern); got != tt.want {
				t.Fatalf("got %d findings, want %d: %+v", got, tt.want, findings)
			}
		})
	}
}

func TestAllowCommentsRequireOptIn(t *testing.T) {
	content := "package a\n\nvar x = \"" + allowTestToken + "\" // gitleaks:allow\nvar y = \"" + allowTestToken + "\" // secure-kit:allow " + allowTestPattern + "\n"
	tests := []struct {
		name             string
		native, gitleaks bool
		want             int
	}{
		{"disabled", false, false, 2},
		{"native only", true, false, 1},
		{"gitleaks only", false, true, 1},
		{"both", true, true, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scanner := newAllowCommentScanner(t, tt.native, tt.gitleaks)
			findings, _ := scanner.ScanContent(Fragment{FilePath: "a.go", Content: content}, nil)
			if got := countPattern(findings, allowTestPattern); got != tt.want {
				t.Fatalf("got %d findings, want %d", got, tt.want)
			}
		})
	}
}

func TestAllowCommentsIgnorePartialFragments(t *testing.T) {
	scanner := newAllowCommentScanner(t, true, true)
	content := "var x = \"" + allowTestToken + "\" // gitleaks:allow\n"
	for _, frag := range []Fragment{
		{FilePath: "a.go", Content: content, partialSource: true},
		{FilePath: "a.go", Content: content, BaseLine: 10},
	} {
		findings, _ := scanner.ScanContent(frag, nil)
		if got := countPattern(findings, allowTestPattern); got != 1 {
			t.Fatalf("partial fragment %+v: got %d findings, want 1", frag, got)
		}
	}
}

func TestAllowCommentsKeepUnannotatedDuplicate(t *testing.T) {
	dir := t.TempDir()
	content := "package a\n\nvar x = \"" + allowTestToken + "\" // gitleaks:allow\nvar y = \"" + allowTestToken + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := newAllowCommentScanner(t, false, true)
	findings, err := Scan(NewDirSource(Target{Mode: TargetNoGit, RepoPath: dir}), scanner)
	if err != nil {
		t.Fatal(err)
	}
	if countPattern(findings, allowTestPattern) != 1 {
		t.Fatalf("want the unannotated occurrence to be reported: %+v", findings)
	}
	for _, f := range findings {
		if f.PatternID == allowTestPattern && f.StartLine != 4 {
			t.Fatalf("reported line %d, want 4", f.StartLine)
		}
	}
}

func countPattern(findings []Finding, pattern string) int {
	n := 0
	for _, f := range findings {
		if f.PatternID == pattern {
			n++
		}
	}
	return n
}

func TestCommentDirectiveReviewCases(t *testing.T) {
	if _, ok := commentDirectives("a.go", "package a\n// gitleaks:allow\nfunc broken(", false, true); ok {
		t.Error("incomplete Go file must not be trusted")
	}
	d, ok := commentDirectives("a.py", "x = f\"{15:=#10x} T\" # gitleaks:allow\n", false, true)
	if !ok || !d[1].gitleaks {
		t.Errorf("format spec starting with '=': %v %v", d, ok)
	}
	d, ok = commentDirectives("a.py", "x = \"a\\\r\nb\"\r\ny = 1 # gitleaks:allow\r\n", false, true)
	if !ok || !d[3].gitleaks {
		t.Errorf("CRLF continuation: %v %v", d, ok)
	}
	if d, _ := parseAllowDirective(" secure-kit:allow company/token", true, false); d.rule != "company/token" {
		t.Errorf("custom rule id: %q", d.rule)
	}
}
