package urlverify

import (
	"os"
	"path/filepath"
	"testing"
)

func TestURLInputReader_Read(t *testing.T) {
	reader := &URLInputReader{
		URLs: []string{
			"https://github.com/owner/repo/blob/main/file.txt",
			"https://github.com/owner/repo/security/secret-scanning/123",
		},
	}

	records, err := reader.Read()
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}

	if records[0].Index != 1 || records[0].URL != "https://github.com/owner/repo/blob/main/file.txt" {
		t.Errorf("first record mismatch: %+v", records[0])
	}

	if records[1].Index != 2 || records[1].URL != "https://github.com/owner/repo/security/secret-scanning/123" {
		t.Errorf("second record mismatch: %+v", records[1])
	}
}

func TestURLInputReader_Empty(t *testing.T) {
	reader := &URLInputReader{URLs: []string{}}
	_, err := reader.Read()
	if err == nil {
		t.Fatal("expected error for empty URL list")
	}
}

func TestFileInputReader_JSON(t *testing.T) {
	content := `[
		{"url": "https://github.com/owner/repo/blob/main/file1.txt"},
		{"url": "https://github.com/owner/repo/blob/main/file2.txt", "name": "file2"}
	]`

	tmpFile := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(tmpFile, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	reader := &FileInputReader{
		FilePath:  tmpFile,
		URLColumn: "url",
	}

	records, err := reader.Read()
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}

	if records[0].Index != 1 || records[0].URL != "https://github.com/owner/repo/blob/main/file1.txt" {
		t.Errorf("first record mismatch: %+v", records[0])
	}

	if records[1].Index != 2 {
		t.Errorf("second record index mismatch: %+v", records[1])
	}
}

func TestFileInputReader_JSONL(t *testing.T) {
	content := `{"url": "https://github.com/owner/repo/blob/main/file1.txt"}
{"url": "https://github.com/owner/repo/blob/main/file2.txt"}
{"url": "https://github.com/owner/repo/security/secret-scanning/42"}
`

	tmpFile := filepath.Join(t.TempDir(), "input.jsonl")
	if err := os.WriteFile(tmpFile, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	reader := &FileInputReader{
		FilePath:  tmpFile,
		URLColumn: "url",
	}

	records, err := reader.Read()
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}

	if len(records) != 3 {
		t.Fatalf("expected 3 records, got %d", len(records))
	}

	for i, rec := range records {
		if rec.Index != i+1 {
			t.Errorf("record %d index mismatch: got %d, want %d", i, rec.Index, i+1)
		}
	}
}

func TestFileInputReader_MissingURLColumn(t *testing.T) {
	content := `[{"name": "file1.txt"}]`

	tmpFile := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(tmpFile, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	reader := &FileInputReader{
		FilePath:  tmpFile,
		URLColumn: "url",
	}

	records, err := reader.Read()
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}
	if len(records) != 1 || records[0].RecordError == "" {
		t.Fatalf("missing URL should be retained as a per-record error: %+v", records)
	}
}

func TestFileInputReader_JSONLRetainsMalformedRecord(t *testing.T) {
	content := `{"url":"https://github.com/owner/repo/blob/main/a.txt"}
not-json
{"url":"https://github.com/owner/repo/blob/main/b.txt"}
`
	tmpFile := filepath.Join(t.TempDir(), "input.jsonl")
	if err := os.WriteFile(tmpFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := (&FileInputReader{FilePath: tmpFile, URLColumn: "url"}).Read()
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}
	if len(records) != 3 || records[1].Index != 2 || records[1].RecordError == "" {
		t.Fatalf("malformed line was not retained at its data record index: %+v", records)
	}
}

func TestFileInputReader_UnsupportedFormat(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "input.csv")
	if err := os.WriteFile(tmpFile, []byte("url\nhttps://..."), 0o600); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	reader := &FileInputReader{
		FilePath:  tmpFile,
		URLColumn: "url",
	}

	_, err := reader.Read()
	if err == nil {
		t.Fatal("expected error for unsupported format")
	}
}

func TestFileExtension(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{"json", "input.json", ".json"},
		{"jsonl", "input.jsonl", ".jsonl"},
		{"csv", "input.csv", ".csv"},
		{"no extension", "input", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getFileExtension(tt.path)
			if got != tt.want {
				t.Errorf("getFileExtension() = %q, want %q", got, tt.want)
			}
		})
	}
}
