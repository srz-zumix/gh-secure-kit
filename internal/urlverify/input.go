package urlverify

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// InputReader reads input from various sources.
type InputReader interface {
	Read() ([]InputRecord, error)
}

// URLInputReader reads URLs from command-line arguments.
type URLInputReader struct {
	URLs []string
}

// Read returns InputRecords from URL list.
func (r *URLInputReader) Read() ([]InputRecord, error) {
	if len(r.URLs) == 0 {
		return nil, fmt.Errorf("no URLs provided")
	}

	var records []InputRecord
	for i, urlStr := range r.URLs {
		records = append(records, InputRecord{
			Index: i + 1,
			URL:   urlStr,
		})
	}
	return records, nil
}

// FileInputReader reads JSON/JSONL from a file.
type FileInputReader struct {
	FilePath  string
	URLColumn string
}

// Read returns InputRecords from file.
func (r *FileInputReader) Read() ([]InputRecord, error) {
	file, err := os.Open(r.FilePath)
	if err != nil {
		return nil, fmt.Errorf("failed to open input file: %w", err)
	}
	defer file.Close()

	ext := getFileExtension(r.FilePath)
	switch ext {
	case ".json":
		return r.readJSON(file)
	case ".jsonl":
		return r.readJSONL(file)
	default:
		return nil, fmt.Errorf("unsupported file format: %s", ext)
	}
}

// readJSON reads a JSON array file.
func (r *FileInputReader) readJSON(reader io.Reader) ([]InputRecord, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	var arr []map[string]interface{}
	if err := json.Unmarshal(data, &arr); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %w", err)
	}

	return r.recordsFromMaps(arr)
}

// readJSONL reads a JSONL file (1 object per line).
func (r *FileInputReader) readJSONL(reader io.Reader) ([]InputRecord, error) {
	scanner := bufio.NewScanner(reader)
	var arr []map[string]interface{}
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			return nil, fmt.Errorf("failed to parse JSONL line %d: %w", lineNum, err)
		}
		arr = append(arr, obj)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read JSONL: %w", err)
	}

	return r.recordsFromMaps(arr)
}

// recordsFromMaps converts a list of maps to InputRecords.
func (r *FileInputReader) recordsFromMaps(maps []map[string]interface{}) ([]InputRecord, error) {
	if len(maps) == 0 {
		return nil, fmt.Errorf("input file is empty")
	}

	urlColumn := r.URLColumn
	if urlColumn == "" {
		urlColumn = "url"
	}

	var records []InputRecord
	for i, obj := range maps {
		urlVal, ok := obj[urlColumn]
		if !ok {
			return nil, fmt.Errorf("input record %d missing URL field %q", i+1, urlColumn)
		}

		urlStr, ok := urlVal.(string)
		if !ok {
			return nil, fmt.Errorf("input record %d URL field is not a string", i+1)
		}

		records = append(records, InputRecord{
			Index:  i + 1,
			URL:    urlStr,
			Fields: obj,
		})
	}

	return records, nil
}

// getFileExtension returns the file extension (with dot).
func getFileExtension(filePath string) string {
	if idx := strings.LastIndex(filePath, "."); idx >= 0 {
		return strings.ToLower(filePath[idx:])
	}
	return ""
}
