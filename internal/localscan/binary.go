package localscan

import (
	"encoding/binary"
	"path/filepath"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
)

const (
	pkcs12File = "pkcs12_file"
	jksFile    = "jks_file"
)

const keyFileDetail = "key container detected; private key presence, password protection, and integrity were not checked"

// ClassifyKeyFile checks the file envelope without decrypting its contents.
func ClassifyKeyFile(path string, data []byte) string {
	if len(data) >= 4 && len(data) <= 8<<20 && data[0] == 0x30 && isPKCS12(data) {
		return "pkcs12"
	}
	if len(data) >= 4 && len(data) <= 1<<20 && binary.BigEndian.Uint32(data) == 0xfeedfeed {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".p12", ".pfx", ".jks", ".keystore", ".der", ".key":
			return "jks"
		}
	}
	return ""
}

func (s *Scanner) ScanKeyFile(frag Fragment, data []byte, format string) []Finding {
	p := s.builtinPattern(format + "_file")
	if p == nil {
		return nil
	}
	hash := plumbing.ComputeHash(plumbing.BlobObject, data).String()
	f, ok := s.makeFinding(*p, frag, hash, "", 0, -1)
	if !ok {
		return nil
	}
	f.Match, f.Secret = "", ""
	f.fileHash = hash
	f.ContentFormat, f.FingerprintBasis, f.Detail = format, "file", keyFileDetail
	return []Finding{f}
}

func (f Fragment) withContent(content string) (Fragment, bool) {
	f.Content = content
	if len(content) >= 4 && len(content) <= 8<<20 && (content[0] == 0x30 || content[0] == 0xfe) {
		f.keyFormat = ClassifyKeyFile(f.FilePath, []byte(content))
	}
	return f, f.keyFormat != "" || !isBinaryString(content)
}

// isBinaryString reports whether content looks like binary data, using a
// simple NUL-byte heuristic over a bounded prefix.
func isBinaryString(content string) bool {
	limit := len(content)
	if limit > 8000 {
		limit = 8000
	}
	for i := 0; i < limit; i++ {
		if content[i] == 0 {
			return true
		}
	}
	return false
}
