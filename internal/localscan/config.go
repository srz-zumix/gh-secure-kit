package localscan

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/pelletier/go-toml/v2"
)

// ConfigFileName is the default configuration file name searched for at the
// repository root.
const ConfigFileName = ".gh-secure-kit-secret-scanning.yml"

// Config is the YAML configuration schema for local secret scanning.
type Config struct {
	Patterns  []ConfigPattern `yaml:"patterns"`
	Allowlist ConfigAllowlist `yaml:"allowlist"`
}

// ConfigPattern defines a user-provided detection pattern, merged with the
// builtin patterns (a matching ID overrides the builtin definition).
type ConfigPattern struct {
	ID          string   `yaml:"id"`
	TokenType   string   `yaml:"token_type"`
	DisplayName string   `yaml:"display_name"`
	Regex       string   `yaml:"regex"`
	Keywords    []string `yaml:"keywords"`
	SecretGroup int      `yaml:"secret_group"`
	Entropy     float64  `yaml:"entropy"`
	MinLength   int      `yaml:"min_length"`
	StopWords   []string `yaml:"stopwords"`
}

// ConfigAllowlist defines exclusions applied to scan findings.
type ConfigAllowlist struct {
	Regexes     []string          `yaml:"regexes"`
	PathRegexes []ConfigPathRegex `yaml:"path_regexes"`
	Paths       []string          `yaml:"paths"`
	Commits     []string          `yaml:"commits"`
	StopWords   []string          `yaml:"stopwords"`
}

// ConfigPathRegex excludes a matching value only in a matching file path.
type ConfigPathRegex struct {
	Path  string `yaml:"path"`
	Regex string `yaml:"regex"`
}

// UnsupportedGitleaksFieldsError reports fields unsupported by the TOML loader.
type UnsupportedGitleaksFieldsError struct {
	Path   string
	Fields []string
}

func (e *UnsupportedGitleaksFieldsError) Error() string {
	return fmt.Sprintf("failed to parse Gitleaks TOML config file %q: unsupported field(s): %s", e.Path, strings.Join(e.Fields, ", "))
}

// LoadConfig reads and parses a configuration file at the given path.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file %q: %w", path, err)
	}
	return &cfg, nil
}

// LoadGitleaksConfig reads the supported custom-rule subset of a Gitleaks TOML file.
func LoadGitleaksConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var gitleaks gitleaksConfig
	if err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&gitleaks); err != nil {
		var strictErr *toml.StrictMissingError
		if errors.As(err, &strictErr) {
			fields := make([]string, 0, len(strictErr.Errors))
			for _, decodeErr := range strictErr.Errors {
				fields = append(fields, strings.Join(decodeErr.Key(), "."))
			}
			return nil, &UnsupportedGitleaksFieldsError{Path: path, Fields: fields}
		}
		return nil, fmt.Errorf("failed to parse Gitleaks TOML config file %q: %w", path, err)
	}
	cfg := &Config{}
	for _, rule := range gitleaks.Rules {
		cfg.Patterns = append(cfg.Patterns, ConfigPattern{
			ID:          rule.ID,
			TokenType:   rule.ID,
			DisplayName: rule.Description,
			Regex:       rule.Regex,
			Keywords:    rule.Keywords,
		})
	}
	return cfg, nil
}

type gitleaksConfig struct {
	Title string         `toml:"title"`
	Rules []gitleaksRule `toml:"rules"`
}

type gitleaksRule struct {
	ID          string   `toml:"id"`
	Description string   `toml:"description"`
	Regex       string   `toml:"regex"`
	Keywords    []string `toml:"keywords"`
}

// DiscoverConfig looks for the default config file starting at dir and
// returns its path, or an empty string if not found.
func DiscoverConfig(dir string) string {
	candidate := filepath.Join(dir, ConfigFileName)
	if _, err := os.Stat(candidate); err == nil {
		return candidate
	}
	return ""
}
