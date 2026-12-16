package localscan

import (
	"slices"
	"strings"
	"testing"
)

func TestGoContextForSelectedLines(t *testing.T) {
	scanner, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	const synthetic = "z5M2b7K4q9S3x6T8"
	const field, key = "Secret", "password"
	content := strings.Join([]string{
		"package fixture",
		"// Caf\u00e9",
		"func example() {",
		"    output.Match, output." + field + " = mask(input), mask(input)",
		"    _ = job{",
		"        " + strings.ToLower(field) + ": input.RawSecret,",
		"    }",
		"    _ = fmt.Sprintf(",
		"        `" + key + ": %s`, input,",
		"    )",
		"    // " + key + ": " + synthetic,
		"    _ = `" + key + ": " + synthetic + "`",
		"}",
	}, "\r\n")
	findings, _ := scanner.ScanContent(Fragment{FilePath: "fixture.go", Content: content}, []LineRange{
		{Start: 4, End: 4}, {Start: 6, End: 6}, {Start: 9, End: 9}, {Start: 12, End: 12},
	})
	var lines []int
	for _, finding := range findings {
		if finding.PatternID != GenericAPIKey || finding.StartColumn != 20 {
			t.Errorf("unexpected finding type or position: %s at %d:%d", finding.PatternID, finding.StartLine, finding.StartColumn)
		}
		lines = append(lines, finding.StartLine)
	}
	if !slices.Equal(lines, []int{12}) {
		t.Errorf("findings on lines %v, want [12]", lines)
	}
}

func TestGoContextExcludesOnlyCodeExpressionsAndFormatVerbs(t *testing.T) {
	scanner, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	const value = "z5M2b7K4q9S3x6T8"
	for _, tc := range []struct {
		name, file, content string
		wantFindings        int
	}{
		{
			name:         "identifier expression",
			file:         "fixture.go",
			content:      "package fixture\nvar password = stored\n",
			wantFindings: 0,
		},
		{
			name:         "range keyword",
			file:         "fixture.go",
			content:      "package fixture\nfunc scan(values []string) { for _, secret := range values { _ = secret } }\n",
			wantFindings: 0,
		},
		{
			name:         "format directive",
			file:         "fixture.go",
			content:      "package fixture\nfunc write(w, value interface{}) { fmt.Fprintf(w, `{\"password\":%#v}`, value) }\n",
			wantFindings: 0,
		},
		{
			name:         "format string verb",
			file:         "fixture.go",
			content:      "package fixture\nfunc format(value interface{}) { _ = fmt.Sprintf(`password: %s`, value) }\n",
			wantFindings: 0,
		},
		{
			name:         "literal in Go string remains detectable",
			file:         "fixture.go",
			content:      "package fixture\nvar input = `password: " + value + "`\n",
			wantFindings: 1,
		},
		{
			name:         "comment remains detectable",
			file:         "fixture.go",
			content:      "// password: " + value + "\npackage fixture\n",
			wantFindings: 1,
		},
		{
			name:         "malformed Go is scanned conservatively",
			file:         "fixture.go",
			content:      "package fixture\nvar password = stored\nfunc {\n",
			wantFindings: 1,
		},
		{
			name:         "format-like text outside a formatting call remains detectable",
			file:         "fixture.go",
			content:      "package fixture\nvar input = `{\"password\":%#v}`\n",
			wantFindings: 1,
		},
		{
			name:         "literal adjacent to format directive remains detectable",
			file:         "fixture.go",
			content:      "package fixture\nfunc write(w, value interface{}) { fmt.Fprintf(w, `{\"password\":\"" + value + "%#v\"}`, value) }\n",
			wantFindings: 1,
		},
		{
			name:         "same syntax in YAML is not treated as Go",
			file:         "fixture.yml",
			content:      "password: stored\n",
			wantFindings: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := scanner.ScanFragment(Fragment{FilePath: tc.file, Content: tc.content})
			if len(findings) != tc.wantFindings {
				t.Fatalf("got %d findings, want %d: %+v", len(findings), tc.wantFindings, findings)
			}
		})
	}
}
