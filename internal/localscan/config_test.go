package localscan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRepositoryConfigExcludesOnlyExactFixtures(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join("..", "..", ConfigFileName))
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := NewScanner(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := NewScanner(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := []string{
		testGitHubToken,
		"ghp_" + strings.Repeat("a1B2c3", 6),
		"AKIA" + strings.Repeat("A", 16),
		"AKIA123456789EXAMPLE",
		"AIza" + strings.Repeat("A", 35),
		"xoxb-1234567890-abcdefghij",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEow", 12),
		"-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("A", 64),
	}
	for index, fixture := range fixtures {
		fragment := Fragment{Content: fixture, FilePath: "session/main.jsonl"}
		matches := baseline.ScanFragment(fragment)
		if len(matches) != 1 {
			t.Fatalf("fixture %d: expected one baseline finding, got %d", index, len(matches))
		}
		if findings := scanner.ScanFragment(fragment); len(findings) != 0 {
			t.Errorf("fixture %d: expected exclusion, got %d findings", index, len(findings))
		}
		changed := fixture[:len(fixture)-1] + "Z"
		fragment.Content = changed
		if findings := scanner.ScanFragment(fragment); len(findings) != 1 {
			t.Errorf("fixture %d: changed value must remain detectable, got %d findings", index, len(findings))
		}
	}
}

func TestRepositoryConfigDoesNotExcludeFindingsInTestFiles(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join("..", "..", ConfigFileName))
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := NewScanner(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	findings := scanner.ScanFragment(Fragment{
		FilePath: "internal/localscan/fixture_test.go",
		Content:  "package localscan\nvar password = \"z5M2b7K4q9S3x6T9\"\n",
	})
	if len(findings) != 1 || findings[0].PatternID != GenericAPIKey {
		t.Fatalf("test-file credential was not detected: %+v", findings)
	}
}

func TestNewScannerRejectsInvalidPathRegexAllowlist(t *testing.T) {
	for _, scoped := range []ConfigPathRegex{
		{Regex: "^fixture$"},
		{Path: "test.go"},
		{Path: "[", Regex: "^fixture$"},
		{Path: "test.go", Regex: "("},
	} {
		if _, err := NewScanner(&Config{Allowlist: ConfigAllowlist{PathRegexes: []ConfigPathRegex{scoped}}}, false); err == nil {
			t.Errorf("accepted invalid path regex allowlist: %+v", scoped)
		}
	}
}

func TestLoadConfigMergesPatternsAndAllowlist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ConfigFileName)
	content := `
patterns:
  - id: custom_token
    token_type: custom_token
    display_name: Custom Token
    regex: "custom_[0-9a-f]{16}"
    keywords: ["custom_"]
allowlist:
  regexes:
    - "^EXAMPLE_.*"
  path_regexes:
    - path: "scoped/*.yml"
      regex: "^fixture$"
  paths:
    - "testdata"
  stopwords:
    - "example"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(cfg.Patterns) != 1 || cfg.Patterns[0].ID != "custom_token" {
		t.Fatalf("unexpected patterns: %+v", cfg.Patterns)
	}
	if len(cfg.Allowlist.Regexes) != 1 || len(cfg.Allowlist.PathRegexes) != 1 ||
		len(cfg.Allowlist.Paths) != 1 || len(cfg.Allowlist.StopWords) != 1 {
		t.Fatalf("unexpected allowlist: %+v", cfg.Allowlist)
	}

	scanner, err := NewScanner(cfg, true)
	if err != nil {
		t.Fatalf("NewScanner() error = %v", err)
	}

	found := false
	for _, p := range scanner.Patterns {
		if p.ID == "custom_token" {
			found = true
			if p.Source != "config" {
				t.Errorf("expected source config, got %q", p.Source)
			}
		}
	}
	if !found {
		t.Fatal("custom_token pattern not merged into scanner")
	}

	for _, tt := range []struct {
		file    string
		content string
		want    int
	}{
		{"scoped/fixture.yml", "password: fixture", 0},
		{"scoped/fixture.yml", "password: different", 1},
		{"elsewhere/fixture.yml", "password: fixture", 1},
	} {
		findings := scanner.ScanFragment(Fragment{FilePath: tt.file, Content: tt.content})
		if len(findings) != tt.want {
			t.Errorf("%s: got %d findings, want %d", tt.file, len(findings), tt.want)
		}
	}
	byteFindings := scanner.scanFragmentBytes(
		Fragment{FilePath: "scoped/fixture.yml"},
		[]byte("password: fixture"),
	)
	if len(byteFindings) != 0 {
		t.Errorf("byte scan: got %d findings, want 0", len(byteFindings))
	}

	// The custom pattern should match, but be excluded by the stopword allowlist.
	findings := scanner.ScanFragment(Fragment{
		Content:  "token custom_0123456789abcdef in an example config",
		FilePath: "config.yml",
	})
	if len(findings) != 0 {
		t.Errorf("expected finding to be allowlisted, got %+v", findings)
	}
}

func TestLoadGitleaksConfigAndScanCustomRule(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gitleaks.toml")
	content := `
title = "fixture rules"

[[rules]]
id = "fixture_service_token"
description = "Fixture Service Token"
regex = '''fixture_token_[A-Z0-9]{12}'''
keywords = ["fixture_token_"]
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadGitleaksConfig(path)
	if err != nil {
		t.Fatalf("LoadGitleaksConfig() error = %v", err)
	}
	if len(cfg.Patterns) != 1 || cfg.Patterns[0].ID != "fixture_service_token" ||
		cfg.Patterns[0].DisplayName != "Fixture Service Token" || cfg.Patterns[0].TokenType != "fixture_service_token" ||
		cfg.Patterns[0].Regex != `fixture_token_[A-Z0-9]{12}` || len(cfg.Patterns[0].Keywords) != 1 {
		t.Fatalf("unexpected Gitleaks rule mapping: %+v", cfg.Patterns)
	}

	scanner, err := BuildScannerWithGitleaks(dir, "", path, true)
	if err != nil {
		t.Fatalf("BuildScannerWithGitleaks() error = %v", err)
	}
	findings := scanner.ScanFragment(Fragment{
		FilePath: "fixture.txt",
		Content:  "token=fixture_token_A1B2C3D4E5F6",
	})
	if !slices.ContainsFunc(findings, func(f Finding) bool {
		return f.PatternID == "fixture_service_token" && f.TokenType == "fixture_service_token" &&
			f.Secret == "fixture_token_A1B2C3D4E5F6"
	}) {
		t.Fatalf("Gitleaks rule did not detect the fixture token: %+v", findings)
	}
}

func TestBuildScannerWithGitleaksMergesAfterYAML(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "custom.yml")
	tomlPath := filepath.Join(dir, "gitleaks.toml")
	yaml := `patterns:
  - id: fixture_override
    regex: 'yaml_token_[A-Z0-9]{8}'
`
	toml := `[[rules]]
id = "fixture_override"
description = "TOML override"
regex = 'toml_token_[A-Z0-9]{8}'
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tomlPath, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}

	scanner, err := BuildScannerWithGitleaks(dir, yamlPath, tomlPath, true)
	if err != nil {
		t.Fatalf("BuildScannerWithGitleaks() error = %v", err)
	}
	if got := scanner.ScanFragment(Fragment{Content: "yaml_token_ABCDEFGH"}); len(got) != 0 {
		t.Fatalf("YAML rule was not overridden: %+v", got)
	}
	if got := scanner.ScanFragment(Fragment{Content: "toml_token_ABCDEFGH"}); !slices.ContainsFunc(got, func(f Finding) bool {
		return f.PatternID == "fixture_override" && f.Secret == "toml_token_ABCDEFGH"
	}) {
		t.Fatalf("expected TOML rule to override YAML rule: %+v", got)
	}
}

func TestLoadGitleaksConfigRejectsUnsupportedFields(t *testing.T) {
	for _, field := range []struct {
		name, content string
	}{
		{"allowlist", `[[rules]]
id = "fixture"
regex = "fixture"
[rules.allowlist]
regexes = ["fixture"]
`},
		{"secretGroup", `[[rules]]
id = "fixture"
regex = "fixture"
secretGroup = 1
`},
		{"entropy", `[[rules]]
id = "fixture"
regex = "fixture"
entropy = 3.5
`},
		{"extend", `[extend]
useDefault = true
`},
	} {
		t.Run(field.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gitleaks.toml")
			if err := os.WriteFile(path, []byte(field.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadGitleaksConfig(path); err == nil || !strings.Contains(err.Error(), field.name) {
				t.Fatalf("LoadGitleaksConfig() error = %v, want diagnostic naming %q", err, field.name)
			}
		})
	}
}

func TestDiscoverConfig(t *testing.T) {
	dir := t.TempDir()
	if got := DiscoverConfig(dir); got != "" {
		t.Errorf("expected no config found, got %q", got)
	}

	path := filepath.Join(dir, ConfigFileName)
	if err := os.WriteFile(path, []byte("patterns: []\n"), 0o600); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}
	if got := DiscoverConfig(dir); got != path {
		t.Errorf("DiscoverConfig() = %q, want %q", got, path)
	}
}
