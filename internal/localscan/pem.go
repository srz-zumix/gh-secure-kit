package localscan

import (
	"encoding/base64"
	"encoding/pem"
	"regexp"
	"strings"
	"unicode"
)

const gcpServiceAccount = "gcp_service_account_key"

var pemNewlines = strings.NewReplacer(`\\r\\n`, "\n", `\\n`, "\n", `\r\n`, "\n", `\n`, "\n", "\r\n", "\n", "\r", "\n")
var legacyPEMNewlines = strings.NewReplacer(`\r\n`, "\n", `\n`, "\n")
var anyPrivateKeyHeader = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)

// ContainsCompletePrivateKey catches short-wrapped PEMs in report metadata.
func ContainsCompletePrivateKey(text string) bool {
	if !strings.Contains(text, "-----END ") {
		return false
	}
	for _, loc := range anyPrivateKeyHeader.FindAllStringIndex(text, -1) {
		if canonical, _ := completePEM(text[loc[0]:]); canonical != "" {
			return true
		}
	}
	return false
}

func completePEM(value string) (canonical, legacy string) {
	const begin = "-----BEGIN "
	if !strings.HasPrefix(value, begin) {
		return "", ""
	}

	headerEnd := strings.Index(value[len(begin):], "-----")
	if headerEnd < 0 {
		return "", ""
	}
	kind := value[len(begin) : len(begin)+headerEnd]
	if !strings.HasSuffix(kind, "PRIVATE KEY") && kind != "PGP PRIVATE KEY BLOCK" {
		return "", ""
	}
	headerEnd += len(begin) + len("-----")
	end := "-----END " + kind + "-----"
	body := value[headerEnd:]
	if next := strings.Index(body, begin); next >= 0 {
		body = body[:next]
	}
	footer := strings.Index(body, end)
	if footer < 0 {
		return "", ""
	}
	footer += headerEnd
	candidate := value[:footer+len(end)]
	old := candidate
	if strings.HasPrefix(value[headerEnd:], `\n`) || strings.HasPrefix(value[headerEnd:], `\r\n`) {
		old = legacyPEMNewlines.Replace(old)
	}
	if block, rest := pem.Decode([]byte(old)); block != nil && block.Type == kind && len(rest) == 0 {
		legacy = old
	}
	normalized := pemNewlines.Replace(candidate)
	if block, rest := pem.Decode([]byte(normalized)); block != nil && block.Type == kind && len(rest) == 0 && len(block.Bytes) > 0 {
		canonical = kind + ":" + base64.StdEncoding.EncodeToString(block.Bytes)
	} else {
		body := pemNewlines.Replace(value[headerEnd:footer])
		if !strings.HasPrefix(body, "\n") || !strings.HasSuffix(strings.TrimRight(body, " \t"), "\n") {
			return "", legacy
		}
		body = strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, body)
		if decoded, err := base64.StdEncoding.DecodeString(body); err == nil && len(decoded) > 0 {
			canonical = kind + ":" + base64.StdEncoding.EncodeToString(decoded)
		}
	}
	return canonical, legacy
}

func addWrappedPEMMatches(p Pattern, locs [][]int, text string) [][]int {
	if !strings.Contains(text, "-----END ") {
		return locs
	}
	original := locs
	for _, header := range p.pemHeader.FindAllStringIndex(text, -1) {
		for len(original) > 0 && original[0][0] < header[0] {
			original = original[1:]
		}
		if len(original) > 0 && original[0][0] == header[0] {
			continue
		}
		if canonical, _ := completePEM(text[header[0]:]); canonical != "" {
			locs = append(locs, header)
		}
	}
	return locs
}

// FingerprintValue returns the input to fingerprinting, not a display value.
func (f Finding) FingerprintValue(normalize bool) string {
	if f.noFingerprint {
		return ""
	}
	if f.fileHash != "" {
		return f.fileHash
	}
	if f.pemMatch {
		if normalize {
			return f.pemValue
		}
		return f.pemLegacy
	}
	secret := f.Secret
	if f.urlQueryValue || f.PatternID == CurlBasicAuth && f.curlPassword {
		return secret
	}
	if f.awsMatch && len(secret) >= 41 {
		secret = secret[len(secret)-41 : len(secret)-1]
	}
	if normalize {
		secret = strings.Trim(pemNewlines.Replace(secret), " \t\r\n\"'")
	}
	return secret
}
