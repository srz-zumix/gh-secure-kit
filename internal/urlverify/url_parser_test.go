package urlverify

import (
	"errors"
	"testing"
)

func TestParseURL_Blob(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		want    *ParsedURL
		wantErr bool
	}{
		{
			name: "valid blob URL",
			url:  "https://github.com/owner/repo/blob/main/path/to/file.txt",
			want: &ParsedURL{
				Host:      "github.com",
				Owner:     "owner",
				Repo:      "repo",
				Type:      "blob",
				Ref:       "main",
				Path:      "path/to/file.txt",
				StartLine: 0,
				EndLine:   0,
			},
			wantErr: false,
		},
		{
			name: "blob URL with line anchor",
			url:  "https://github.com/owner/repo/blob/main/file.txt#L10",
			want: &ParsedURL{
				Host:      "github.com",
				Owner:     "owner",
				Repo:      "repo",
				Type:      "blob",
				Ref:       "main",
				Path:      "file.txt",
				StartLine: 10,
				EndLine:   10,
			},
			wantErr: false,
		},
		{
			name: "blob URL with line range",
			url:  "https://github.com/owner/repo/blob/main/file.txt#L10-L20",
			want: &ParsedURL{
				Host:      "github.com",
				Owner:     "owner",
				Repo:      "repo",
				Type:      "blob",
				Ref:       "main",
				Path:      "file.txt",
				StartLine: 10,
				EndLine:   20,
			},
			wantErr: false,
		},
		{
			name:    "invalid scheme",
			url:     "http://github.com/owner/repo/blob/main/file.txt",
			wantErr: true,
		},
		{
			name:    "empty URL",
			url:     "",
			wantErr: true,
		},
		{
			name:    "malformed URL",
			url:     "not a url",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseURL(tt.url)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseURL() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if got.Host != tt.want.Host || got.Owner != tt.want.Owner || got.Repo != tt.want.Repo {
					t.Errorf("ParseURL() got = %+v, want %+v", got, tt.want)
				}
				if got.Type != tt.want.Type || got.Ref != tt.want.Ref || got.Path != tt.want.Path {
					t.Errorf("ParseURL() got = %+v, want %+v", got, tt.want)
				}
				if got.StartLine != tt.want.StartLine || got.EndLine != tt.want.EndLine {
					t.Errorf("ParseURL() got = %+v, want %+v", got, tt.want)
				}
			}
		})
	}
}

func TestParseURL_Alert(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		want    *ParsedURL
		wantErr bool
	}{
		{
			name: "valid alert URL",
			url:  "https://github.com/owner/repo/security/secret-scanning/123",
			want: &ParsedURL{
				Host:     "github.com",
				Owner:    "owner",
				Repo:     "repo",
				Type:     "alert",
				AlertNum: 123,
			},
			wantErr: false,
		},
		{
			name:    "invalid alert number",
			url:     "https://github.com/owner/repo/security/secret-scanning/abc",
			wantErr: true,
		},
		{
			name:    "zero alert number",
			url:     "https://github.com/owner/repo/security/secret-scanning/0",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseURL(tt.url)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseURL() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if got.Host != tt.want.Host || got.Owner != tt.want.Owner || got.Repo != tt.want.Repo {
					t.Errorf("ParseURL() got = %+v, want %+v", got, tt.want)
				}
				if got.Type != tt.want.Type || got.AlertNum != tt.want.AlertNum {
					t.Errorf("ParseURL() got = %+v, want %+v", got, tt.want)
				}
			}
		})
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		name string
		host string
		want string
	}{
		{
			name: "github.com",
			host: "GITHUB.COM",
			want: "github.com",
		},
		{
			name: "with trailing slash",
			host: "github.com/",
			want: "github.com",
		},
		{
			name: "with spaces",
			host: "  github.com  ",
			want: "github.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeHost(tt.host)
			if got != tt.want {
				t.Errorf("NormalizeHost() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseURLRejectsInvalidAnchorsAndEncodedSeparators(t *testing.T) {
	tests := []string{
		"https://github.com/owner/repo/blob/main/file.txt#L0",
		"https://github.com/owner/repo/blob/main/file.txt#L20-L10",
		"https://github.com/owner/repo/blob/main/file.txt#L999999999999999999999",
		"https://github.com/owner/repo/blob/main/file.txt#not-a-line",
		"https://github.com/owner/repo/blob/main%2Fbranch/file.txt",
		"https://github.com//owner/repo/blob/main/file.txt",
	}
	for _, rawURL := range tests {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := ParseURL(rawURL); err == nil {
				t.Fatalf("ParseURL(%q) unexpectedly succeeded", rawURL)
			}
		})
	}
}

func TestParseURLPreservesNonDefaultPort(t *testing.T) {
	parsed, err := ParseURL("https://ghe.example.test:8443/owner/repo/blob/main/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "ghe.example.test:8443" {
		t.Fatalf("Host = %q, want configured host and port", parsed.Host)
	}
}

func TestParseURLRetainsExplicitSingleLineRange(t *testing.T) {
	parsed, err := ParseURL("https://github.com/owner/repo/blob/main/file.txt#L7-L7")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.LineRange || parsed.StartLine != 7 || parsed.EndLine != 7 {
		t.Fatalf("line range = %+v, want explicit L7-L7", parsed)
	}
}

func TestParseURLRejectsCommitURLWithGuidance(t *testing.T) {
	_, err := ParseURL("https://github.com/owner/repo/commit/0123456789abcdef0123456789abcdef01234567")
	if !errors.Is(err, ErrCommitURL) {
		t.Fatalf("ParseURL() error = %v, want ErrCommitURL", err)
	}
}
