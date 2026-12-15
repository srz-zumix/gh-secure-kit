package urlverify

import (
	"strings"
	"testing"

	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
)

func BenchmarkScanJSON8MiB(b *testing.B) {
	const entry = `{"name":"fixture","enabled":true,"value":"ordinary scan benchmark text","count":42},`
	content := []byte(`[` + strings.Repeat(entry, ((8<<20)-4)/len(entry)) + `{}]`)
	scanner, err := localscan.NewScanner(nil, true)
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	for b.Loop() {
		findings, status, _ := scanContent(scanner, content, "fixture.json", "", 1, string(content))
		if status != "decoded" || len(findings) != 0 {
			b.Fatalf("unexpected scan: %d findings, status %q", len(findings), status)
		}
	}
}

func BenchmarkScanYAMLRange1MiB(b *testing.B) {
	const entry = "- label: >-\n    ordinary scan benchmark text\n    continued on the selected line\n"
	repeats := (1 << 20) / len(entry)
	content := []byte("outside: " + testGitHubToken() + "\nvalues:\n" + strings.Repeat(entry, repeats) +
		"- label: >-\n    " + testGitHubToken() + "\n    continued on the selected line\n")
	scanner, err := localscan.NewScanner(nil, true)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(content)))
	b.ReportAllocs()
	for b.Loop() {
		findings, status, _ := scanContent(scanner, content, "fixture.yaml", "", repeats*3+4, "    "+testGitHubToken())
		if status != "decoded" || len(findings) != 1 || findings[0].StartLine != repeats*3+4 {
			b.Fatalf("unexpected scan: %d findings, status %q", len(findings), status)
		}
	}
}
