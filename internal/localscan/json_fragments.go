package localscan

import (
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

// ignoredJSONKeys lists keys whose values are excluded as potentially encrypted.
var ignoredJSONKeys = []string{"encryptedContent", "encrypted_content", "encrypted"}

// jsonString is a decoded string from a JSON document and the line it ends on.
type jsonString struct {
	Value   string
	Line    int
	raw     string
	key     string
	account *jsonAccount
	column  int
	offset  int
	plain   bool
}

type jsonAccount struct {
	email, id string
}

func jsonFileType(path string) (known, lines bool) {
	path = strings.ToLower(path)
	if strings.HasSuffix(path, ".tfstate.backup") {
		return true, false
	}
	switch filepath.Ext(path) {
	case ".jsonl", ".ndjson":
		return true, true
	case ".json", ".tfstate", ".ipynb", ".har":
		return true, false
	default:
		return false, false
	}
}

// streamJSONFragments yields fragments for the string values of a JSON
// document, or of each line of a JSON Lines document, so escaped content
// such as "\n" inside a PEM key is scanned in its decoded form. A string
// value of an object member is yielded together with its key as
// `"key": "value"` so detectors that need the key context (e.g.
// aws_secret_access_key) still match. Content that does not parse as JSON is
// yielded as raw text instead. base supplies the fragment metadata (file
// path, source, session).
func streamJSONFragments(content string, jsonl bool, base Fragment, yield func(Fragment) error) error {
	_, err := streamJSONFragmentsWithStatus(content, jsonl, false, base, yield)
	return err
}

// StreamJSONFragments emits decoded JSON values or raw malformed input.
// The boolean reports whether any JSON document required raw fallback.
func StreamJSONFragments(content string, jsonl bool, base Fragment, yield func(Fragment) error) (bool, error) {
	return streamJSONFragmentsWithStatus(content, jsonl, true, base, yield)
}

func streamJSONFragmentsWithStatus(content string, jsonl, strict bool, base Fragment, yield func(Fragment) error) (bool, error) {
	emit := func(s jsonString) error {
		f := base
		f.Content = s.Value
		f.Line = s.Line
		return yield(f)
	}

	if !jsonl {
		var strs []jsonString
		var err error
		if strict && !json.Valid([]byte(content)) {
			err = io.ErrUnexpectedEOF
		} else {
			strs, err = jsonStrings(content, 1, false)
		}
		if err != nil {
			f := base
			f.Content = content
			return true, yield(f)
		}
		for _, s := range strs {
			if err := emit(s); err != nil {
				return false, err
			}
		}
		return false, nil
	}

	lineNo := 0
	malformed := false
	for rest := content; rest != ""; {
		var line string
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			line, rest = rest, ""
		}
		lineNo++
		if strings.TrimSpace(line) == "" {
			continue
		}
		var strs []jsonString
		var err error
		if strict && !json.Valid([]byte(line)) {
			err = io.ErrUnexpectedEOF
		} else {
			strs, err = jsonStrings(line, lineNo, false)
		}
		if err != nil {
			malformed = true
			if err := emit(jsonString{Value: line, Line: lineNo}); err != nil {
				return malformed, err
			}
			continue
		}
		for _, s := range strs {
			if err := emit(s); err != nil {
				return malformed, err
			}
		}
	}
	return malformed, nil
}

// jsonStrings decodes the non-empty strings in text, which may hold several
// concatenated JSON values. firstLine is the line number of text's first
// line. An object member with a string value is returned as a single
// `"key": "value"` entry; other keys and strings are returned on their own.
// Values under ignoredJSONKeys are omitted. It returns an error when text is
// not valid JSON.
func jsonStrings(text string, firstLine int, accounts bool) ([]jsonString, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var out []jsonString
	line := firstLine
	var prev int64
	lineStart := 0
	type container struct {
		object                    bool
		expectKey                 bool
		skip                      bool
		key                       string
		keyLine                   int
		keyOffset                 int
		accountType, email, keyID string
		keyIndex                  int
	}
	var stack []container
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			// Token reports a truncated document as a clean EOF.
			if len(stack) != 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		off := dec.InputOffset()
		advanced := text[prev:off]
		if lf := strings.LastIndexByte(advanced, '\n'); lf >= 0 {
			line += strings.Count(advanced[:lf], "\n") + 1
			lineStart = int(prev) + lf + 1
		}
		prev = off

		var parent *container
		if len(stack) > 0 {
			parent = &stack[len(stack)-1]
		}
		if parent != nil && parent.object && parent.expectKey {
			if key, ok := tok.(string); ok {
				parent.expectKey = false
				parent.key, parent.keyLine = key, line
				parent.keyOffset = int(off) - len(advanced) + strings.IndexByte(advanced, '"') + 1
				continue
			}
		}

		// Resolve the member key (if any) that this value belongs to.
		skip := parent != nil && parent.skip
		key, keyLine, keyOffset, member := "", 0, 0, false
		if parent != nil && parent.object {
			key, keyLine, member = parent.key, parent.keyLine, true
			keyOffset = parent.keyOffset
			skip = skip || slices.Contains(ignoredJSONKeys, key)
			if d, ok := tok.(json.Delim); !ok || d == '{' || d == '[' {
				parent.expectKey = true
			}
		}
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			if accounts && parent.object && parent.accountType == "service_account" && parent.email != "" && parent.keyIndex > 0 {
				out[parent.keyIndex-1].account = &jsonAccount{parent.email, parent.keyID}
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if accounts && member && !skip {
			value, _ := tok.(string)
			switch key {
			case "type":
				parent.accountType = value
			case "client_email":
				parent.email = value
			case "private_key_id":
				parent.keyID = value
			case "private_key":
				parent.keyIndex = 0
				if value != "" {
					parent.keyIndex = len(out) + 1
				}
			}
		}

		switch v := tok.(type) {
		case json.Delim:
			if member && key != "" && !skip {
				out = append(out, jsonString{Value: key, Line: keyLine, offset: keyOffset})
			}
			stack = append(stack, container{object: v == '{', expectKey: v == '{', skip: skip})
		case string:
			if skip {
				continue
			}
			column, plain := 0, false
			offset := 0
			if quote := strings.IndexByte(advanced, '"'); quote >= 0 {
				offset = int(off) - len(advanced) + quote + 1
				column = offset - lineStart + 1
				plain = len(advanced)-quote-2 == len(v) && !strings.ContainsRune(advanced[quote+1:], '\\')
			}
			switch {
			case member && key != "":
				out = append(out, jsonString{Value: `"` + key + `": "` + v + `"`, Line: line, raw: v, key: key, column: column, offset: offset, plain: plain})
			case v != "":
				out = append(out, jsonString{Value: v, Line: line, raw: v, column: column, offset: offset, plain: plain})
			}
		case json.Number:
			// Numeric values may hold credentials such as numeric codes,
			// so scan their literal text with the key context.
			if skip {
				continue
			}
			if member && key != "" {
				out = append(out, jsonString{Value: `"` + key + `": ` + v.String(), Line: line, raw: v.String(), key: key, offset: int(off) - len(v.String())})
			} else {
				out = append(out, jsonString{Value: v.String(), Line: line, offset: int(off) - len(v.String())})
			}
		default:
			if member && key != "" && !skip {
				out = append(out, jsonString{Value: key, Line: keyLine, offset: keyOffset})
			}
		}
	}
}
