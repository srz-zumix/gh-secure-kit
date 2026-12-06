package recommended

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cli/cli/v2/pkg/cmdutil"
	"github.com/cli/go-gh/v2/pkg/repository"
	"github.com/srz-zumix/go-gh-extension/pkg/render"
)

func captureRenderOutput(t *testing.T, renderFunc func() error) string {
	t.Helper()
	output, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = output
	t.Cleanup(func() {
		os.Stdout = stdout
		_ = output.Close()
	})
	if err := renderFunc(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = stdout
	data, err := os.ReadFile(output.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func normalizeMarkdownTable(t *testing.T, output string) string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) < 2 {
		t.Fatalf("missing Markdown header or separator:\n%s", output)
	}
	columns := 0
	for index, line := range lines {
		if !strings.HasPrefix(line, "|") || !strings.HasSuffix(line, "|") {
			t.Fatalf("invalid Markdown row: %q", line)
		}
		var cells []string
		start, escaped := 1, false
		for i := 1; i < len(line); i++ {
			if line[i] == '|' && !escaped {
				cells = append(cells, strings.TrimSpace(line[start:i]))
				start = i + 1
			}
			if line[i] == '\\' {
				escaped = !escaped
			} else {
				escaped = false
			}
		}
		if index == 0 {
			columns = len(cells)
		}
		if len(cells) != columns {
			t.Fatalf("row has %d columns, want %d: %q", len(cells), columns, line)
		}
		if index == 1 {
			for _, cell := range cells {
				if strings.Trim(cell, ":-") != "" || strings.Count(cell, "-") < 3 {
					t.Fatalf("invalid Markdown separator: %q", cell)
				}
			}
		}
		lines[index] = "| " + strings.Join(cells, " | ") + " |"
	}
	return strings.Join(lines, "\n")
}

func TestRenderMarkdownResults(t *testing.T) {
	detail := "detail <script>\r\nnext|part " + strings.Repeat("long detail ", 12) + "end"
	result := Result{
		Rule: Rule{
			ID:       "GSK900",
			Severity: SeverityHigh,
			Scope:    ScopeRepository,
			Fixable:  true,
			Title:    "Title | <b>bold</b>",
		},
		Target:      "target\\|one\r\nline",
		Status:      StatusFail,
		Detail:      detail,
		SettingsURL: "https://github.com/example-org/example-repo/settings",
	}
	output := captureRenderOutput(t, func() error {
		return RenderResults(render.RendererOptions{Format: render.FormatMarkdown}, []Result{result})
	})
	if got := strings.Count(strings.Trim(output, "\n"), "\n") + 1; got != 3 {
		t.Fatalf("want three physical table lines, got %d:\n%s", got, output)
	}
	output = normalizeMarkdownTable(t, output)
	for _, want := range []string{
		"| Rule | Severity | Scope | Target | Status | Fixable | Title | Detail | Settings URL |",
		"| GSK900 | high | repository | target\\\\\\|one<br>line | fail | true | Title \\| &lt;b&gt;bold&lt;/b&gt; | detail &lt;script&gt;<br>next\\|part " + strings.Repeat("long detail ", 12) + "end | https://github.com/example-org/example-repo/settings |",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("Markdown output missing %q:\n%s", want, output)
		}
	}
}

func TestRenderMarkdownRules(t *testing.T) {
	rule := Rule{
		ID:       "GSK901",
		GHQRID:   "GHQR-1",
		Severity: SeverityMedium,
		Scope:    ScopeOrganization,
		Category: "Access | control",
		Fixable:  false,
		Title:    "Organization settings",
	}
	output := captureRenderOutput(t, func() error {
		return RenderRules(render.RendererOptions{Format: render.FormatMarkdown}, []Rule{rule})
	})
	output = normalizeMarkdownTable(t, output)
	for _, want := range []string{
		"| Rule | GHQR ID | Severity | Scope | Category | Fixable | Title |",
		"| GSK901 | GHQR-1 | medium | organization | Access \\| control | false | Organization settings |",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("Markdown output missing %q:\n%s", want, output)
		}
	}
}

func TestRenderMarkdownApplyResults(t *testing.T) {
	rule := Rule{
		ID:       "GSK902",
		Severity: SeverityHigh,
		Fixable:  true,
		Title:    "Fix setting",
	}
	results := []ApplyResult{
		{Result: Result{Rule: rule, Target: "repo", Status: StatusFail, Detail: "could not fix", SettingsURL: "https://github.com/settings"}, Error: errors.New("denied|retry")},
		{Result: Result{Rule: rule, Target: "repo", Status: StatusFail, Detail: "fixed"}, Applied: true},
		{Result: Result{Rule: rule, Target: "repo", Status: StatusFail, Detail: "can fix"}, Applied: true, DryRun: true},
		{Result: Result{Rule: rule, Target: "ignored", Status: StatusPass}},
	}
	output := captureRenderOutput(t, func() error {
		return RenderApplyResults(render.RendererOptions{Format: render.FormatMarkdown}, results, false)
	})
	output = normalizeMarkdownTable(t, output)
	for _, want := range []string{
		"| Rule | Severity | Target | Status | Applied | Title | Detail | Settings URL |",
		"| GSK902 | high | repo | fail | error: denied\\|retry | Fix setting | could not fix | https://github.com/settings |",
		"| GSK902 | high | repo | fail | true | Fix setting | fixed |  |",
		"| GSK902 | high | repo | fail | would apply | Fix setting | can fix |  |",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("Markdown output missing %q:\n%s", want, output)
		}
	}
	if strings.Contains(output, "ignored") {
		t.Errorf("unapplied result should be filtered from output:\n%s", output)
	}
}

func TestRenderMarkdownEmptyResults(t *testing.T) {
	tests := []struct {
		name string
		run  func() error
		want string
	}{
		{
			name: "check",
			run:  func() error { return RenderResults(render.RendererOptions{Format: render.FormatMarkdown}, nil) },
			want: "No rules evaluated.\n",
		},
		{
			name: "list",
			run:  func() error { return RenderRules(render.RendererOptions{Format: render.FormatMarkdown}, nil) },
			want: "No rules found.\n",
		},
		{
			name: "apply",
			run:  func() error { return RenderApplyResults(render.RendererOptions{Format: render.FormatMarkdown}, nil, true) },
			want: "No fixes would be applied.\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := captureRenderOutput(t, tt.run); got != tt.want {
				t.Errorf("output = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRenderSettingsLinks(t *testing.T) {
	rule, ok := RuleByID("GSK501")
	if !ok {
		t.Fatal("rule GSK501 not found")
	}
	repo := repository.Repository{Host: "github.example.com", Owner: "example-org"}
	result := Result{Rule: rule, Target: repo.Owner, Status: StatusFail, SettingsURL: rule.settingsURL(repo)}
	unknown := Result{Rule: Rule{ID: "GSK104"}, Status: StatusFail}
	tests := []struct {
		name   string
		render func(cmdutil.Exporter) error
	}{
		{"check", func(exporter cmdutil.Exporter) error {
			return RenderResults(render.RendererOptions{Exporter: exporter}, []Result{result, unknown})
		}},
		{"apply", func(exporter cmdutil.Exporter) error {
			return RenderApplyResults(render.RendererOptions{Exporter: exporter}, []ApplyResult{
				{Result: result, Error: os.ErrPermission},
				{Result: unknown, Error: os.ErrPermission},
			}, false)
		}},
	}
	for _, tt := range tests {
		for _, format := range []string{"table", "json"} {
			t.Run(tt.name+"/"+format, func(t *testing.T) {
				output, err := os.CreateTemp(t.TempDir(), "output")
				if err != nil {
					t.Fatal(err)
				}
				stdout := os.Stdout
				os.Stdout = output
				t.Cleanup(func() {
					os.Stdout = stdout
					_ = output.Close()
				})
				var exporter cmdutil.Exporter
				if format == "json" {
					exporter = cmdutil.NewJSONExporter()
				}
				if err := tt.render(exporter); err != nil {
					t.Fatal(err)
				}
				os.Stdout = stdout
				data, err := os.ReadFile(output.Name())
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(data), result.SettingsURL) {
					t.Fatalf("settings URL missing from output: %s", data)
				}
				if format == "json" {
					var entries []map[string]any
					if err := json.Unmarshal(data, &entries); err != nil {
						t.Fatal(err)
					}
					if len(entries) != 2 || entries[0]["settings_url"] != result.SettingsURL {
						t.Fatalf("unexpected JSON output: %s", data)
					}
					if _, exists := entries[1]["settings_url"]; exists {
						t.Fatalf("unknown settings URL should be omitted: %s", data)
					}
				} else if !strings.Contains(string(data), "SETTINGS URL") {
					t.Errorf("settings URL column missing: %s", data)
				}
			})
		}
	}
}

func TestSettingsURL(t *testing.T) {
	tests := []struct {
		name string
		rule Rule
		repo repository.Repository
		want string
	}{
		{"organization", Rule{Scope: ScopeOrganization, SettingsPath: "security"}, repository.Repository{Host: "github.com", Owner: "example-org"}, "https://github.com/organizations/example-org/settings/security"},
		{"enterprise repository", Rule{Scope: ScopeRepository, SettingsPath: "actions"}, repository.Repository{Host: "github.example.com", Owner: "example-org", Name: "example-repo"}, "https://github.example.com/example-org/example-repo/settings/actions"},
		{"default host", Rule{Scope: ScopeRepository, SettingsPath: "branches"}, repository.Repository{Owner: "example-org", Name: "example-repo"}, "https://github.com/example-org/example-repo/settings/branches"},
		{"unknown location", Rule{Scope: ScopeRepository}, repository.Repository{Host: "github.com", Owner: "example-org", Name: "example-repo"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.rule.settingsURL(tt.repo); got != tt.want {
				t.Errorf("settingsURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResultJSONSettingsURL(t *testing.T) {
	for _, settingsURL := range []string{"", "https://github.com/organizations/example-org/settings/security"} {
		data, err := json.Marshal(newResultJSON(Result{SettingsURL: settingsURL}))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "settings_url") != (settingsURL != "") {
			t.Errorf("unexpected settings_url presence in %s", data)
		}
		if got := newResultJSON(Result{SettingsURL: settingsURL}).SettingsURL; got != settingsURL {
			t.Errorf("SettingsURL = %q, want %q", got, settingsURL)
		}
	}
}

func TestRuleSettingsLinks(t *testing.T) {
	tests := []struct {
		id   string
		want string
	}{
		{"GSK501", "https://github.example.com/organizations/example-org/settings/security"},
		{"GSK101", "https://github.example.com/example-org/example-repo/settings/security_analysis"},
		{"GSK125", "https://github.example.com/example-org/example-repo/settings"},
		{"GSK132", "https://github.example.com/example-org/example-repo/settings/actions"},
		{"GSK135", "https://github.example.com/example-org/example-repo/settings/environments"},
		{"GSK140", "https://github.example.com/example-org/example-repo/settings/rules"},
		{"GSK503", "https://github.example.com/organizations/example-org/settings/member_privileges"},
		{"GSK523", "https://github.example.com/organizations/example-org/settings/actions/runner-groups"},
		{"GSK144", "https://github.example.com/example-org/example-repo/settings/hooks"},
		{"GSK524", "https://github.example.com/organizations/example-org/settings/hooks"},
		{"GSK104", ""},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			rule, ok := RuleByID(tt.id)
			if !ok {
				t.Fatalf("rule %s not found", tt.id)
			}
			repo := repository.Repository{Host: "github.example.com", Owner: "example-org", Name: "example-repo"}
			if got := rule.settingsURL(repo); got != tt.want {
				t.Errorf("settingsURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWrapText(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		width int
		want  string
	}{
		{"empty", "", 10, ""},
		{"short", "hello world", 20, "hello world"},
		{"wrap", "aaa bbb ccc ddd", 7, "aaa bbb\nccc ddd"},
		{"long word", "abcdefghij kl", 5, "abcdefghij\nkl"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := wrapText(tt.in, tt.width); got != tt.want {
				t.Errorf("wrapText(%q, %d) = %q, want %q", tt.in, tt.width, got, tt.want)
			}
		})
	}
}
