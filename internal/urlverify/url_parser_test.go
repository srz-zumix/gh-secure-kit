package urlverify

import (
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
