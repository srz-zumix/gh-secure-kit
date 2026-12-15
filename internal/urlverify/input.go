package urlverify

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

const maxInputRecordBytes = 2 << 20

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
		return nil, fmt.Errorf("failed to open input file")
	}
	defer func() { _ = file.Close() }()

	ext := getFileExtension(r.FilePath)
	switch ext {
	case ".json":
		return r.readJSON(file)
	case ".jsonl":
		return r.readJSONL(file)
	default:
		return nil, fmt.Errorf("unsupported input file format")
	}
}

// readJSON reads a JSON array file.
func (r *FileInputReader) readJSON(reader io.Reader) ([]InputRecord, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	var rawRecords []json.RawMessage
	if err := json.Unmarshal(data, &rawRecords); err != nil || rawRecords == nil {
		return nil, fmt.Errorf("input JSON must be an array")
	}
	records := make([]InputRecord, 0, len(rawRecords))
	for i, raw := range rawRecords {
		var fields map[string]interface{}
		if err := decodeJSONNumber(raw, &fields); err != nil || fields == nil {
			records = append(records, InputRecord{Index: i + 1, RecordError: "input record must be a JSON object"})
			continue
		}
		records = append(records, r.recordFromMap(i+1, fields))
	}
	return r.validateRecords(records)
}

// readJSONL reads a JSONL file (1 object per line).
func (r *FileInputReader) readJSONL(reader io.Reader) ([]InputRecord, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), maxInputRecordBytes)
	var records []InputRecord
	recordNum := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		recordNum++
		var obj map[string]interface{}
		if err := decodeJSONNumber([]byte(line), &obj); err != nil {
			records = append(records, InputRecord{Index: recordNum, RecordError: "input record is not valid JSON"})
			continue
		}
		if obj == nil {
			records = append(records, InputRecord{Index: recordNum, RecordError: "input record must be a JSON object"})
			continue
		}
		records = append(records, r.recordFromMap(recordNum, obj))
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read input file")
	}

	return r.validateRecords(records)
}

func (r *FileInputReader) recordFromMap(index int, fields map[string]interface{}) InputRecord {
	urlColumn := r.URLColumn
	if urlColumn == "" {
		urlColumn = "url"
	}
	urlValue, ok := fields[urlColumn]
	if !ok {
		return InputRecord{Index: index, Fields: fields, RecordError: "input record is missing the URL field"}
	}
	urlString, ok := urlValue.(string)
	if !ok || urlString == "" {
		return InputRecord{Index: index, Fields: fields, RecordError: "input record URL field must be a non-empty string"}
	}
	return InputRecord{Index: index, URL: urlString, Fields: fields}
}

func (r *FileInputReader) validateRecords(records []InputRecord) ([]InputRecord, error) {
	if len(records) == 0 {
		return nil, fmt.Errorf("input file is empty")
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

// decodeJSONNumber decodes exactly one JSON value, preserving numbers as json.Number.
func decodeJSONNumber(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("unexpected data after JSON value")
	}
	return nil
}
