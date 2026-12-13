package urlverify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// Fingerprint method names accepted by the URL verification command.
const (
	FingerprintSHA256     = "sha256"
	FingerprintHMACSHA256 = "hmac-sha256"
	FingerprintNone       = "none"

	fingerprintHMACAlgorithm = "hmac-sha256-v1"
	fingerprintDomain        = "gh-secure-kit:fingerprint:v1\x00"
	fingerprintKeyIDDomain   = "gh-secure-kit:key-id:v1"
	maxFingerprintKeyFile    = 4 << 10
	minFingerprintKeyBytes   = 32
)

// Fingerprinter calculates output fingerprints without exposing its key.
type Fingerprinter struct {
	method string
	key    []byte
	keyID  string
}

// LoadFingerprinter validates and loads fingerprint configuration.
func LoadFingerprinter(method, keyEnv, keyFile string) (*Fingerprinter, bool, error) {
	if method == "" {
		method = FingerprintNone
	}
	if err := validateFingerprintOptions(method, keyEnv, keyFile); err != nil {
		return nil, false, err
	}
	if method != FingerprintHMACSHA256 {
		return &Fingerprinter{method: method}, false, nil
	}

	var (
		key      []byte
		warnMode bool
		err      error
	)
	if keyEnv != "" {
		value, exists := os.LookupEnv(keyEnv)
		if !exists || value == "" {
			return nil, false, fmt.Errorf("fingerprint key environment variable is unavailable")
		}
		key = []byte(value)
	} else {
		key, warnMode, err = readFingerprintKeyFile(keyFile)
		if err != nil {
			return nil, false, err
		}
	}
	key = trimOneLineEnding(key)
	if len(key) < minFingerprintKeyBytes {
		clear(key)
		return nil, false, fmt.Errorf("fingerprint key must be at least 32 bytes")
	}
	return newHMACFingerprinter(key), warnMode, nil
}

func validateFingerprintOptions(method, keyEnv, keyFile string) error {
	if method == "" {
		method = FingerprintNone
	}
	if method != FingerprintSHA256 && method != FingerprintHMACSHA256 && method != FingerprintNone {
		return fmt.Errorf("--fingerprint must be sha256, hmac-sha256, or none")
	}
	if keyEnv != "" && keyFile != "" {
		return fmt.Errorf("--fingerprint-key-env and --fingerprint-key-file cannot be used together")
	}
	if method != FingerprintHMACSHA256 && (keyEnv != "" || keyFile != "") {
		return fmt.Errorf("fingerprint keys require --fingerprint hmac-sha256")
	}
	if method == FingerprintHMACSHA256 && keyEnv == "" && keyFile == "" {
		return fmt.Errorf("--fingerprint hmac-sha256 requires a key source")
	}
	return nil
}

func readFingerprintKeyFile(path string) ([]byte, bool, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("fingerprint key file is unavailable or is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("fingerprint key file is unavailable or is not a regular file")
	}
	defer func() { _ = file.Close() }()

	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("fingerprint key file is unavailable or is not a regular file")
	}
	if info.Size() > maxFingerprintKeyFile {
		return nil, false, fmt.Errorf("fingerprint key file exceeds 4 KiB")
	}
	key, err := io.ReadAll(io.LimitReader(file, maxFingerprintKeyFile+1))
	if err != nil {
		clear(key)
		return nil, false, fmt.Errorf("fingerprint key file could not be read")
	}
	if len(key) > maxFingerprintKeyFile {
		clear(key)
		return nil, false, fmt.Errorf("fingerprint key file exceeds 4 KiB")
	}
	return key, fingerprintKeyFileIsReadableByOthers(info), nil
}

func trimOneLineEnding(value []byte) []byte {
	if len(value) >= 2 && value[len(value)-2] == '\r' && value[len(value)-1] == '\n' {
		clear(value[len(value)-2:])
		return value[:len(value)-2]
	}
	if len(value) > 0 && value[len(value)-1] == '\n' {
		value[len(value)-1] = 0
		return value[:len(value)-1]
	}
	return value
}

func newHMACFingerprinter(key []byte) *Fingerprinter {
	keyIDMAC := hmac.New(sha256.New, key)
	_, _ = io.WriteString(keyIDMAC, fingerprintKeyIDDomain)
	keyID := hex.EncodeToString(keyIDMAC.Sum(nil))[:16]
	return &Fingerprinter{method: FingerprintHMACSHA256, key: key, keyID: keyID}
}

// Calculate returns the display digest, algorithm name, and optional key ID.
func (f *Fingerprinter) Calculate(secret string) (string, string, string) {
	switch f.method {
	case FingerprintSHA256:
		digest := sha256.Sum256([]byte(secret))
		return hex.EncodeToString(digest[:]), FingerprintSHA256, ""
	case FingerprintHMACSHA256:
		mac := hmac.New(sha256.New, f.key)
		_, _ = io.WriteString(mac, fingerprintDomain)
		_, _ = io.WriteString(mac, secret)
		return hex.EncodeToString(mac.Sum(nil)), fingerprintHMACAlgorithm, f.keyID
	default:
		return "", FingerprintNone, ""
	}
}

// Metadata returns the algorithm and key ID used by this fingerprinter.
func (f *Fingerprinter) Metadata() (string, string) {
	switch f.method {
	case FingerprintSHA256:
		return FingerprintSHA256, ""
	case FingerprintHMACSHA256:
		return fingerprintHMACAlgorithm, f.keyID
	default:
		return FingerprintNone, ""
	}
}

// Clear removes the in-memory HMAC key after fingerprint calculation.
func (f *Fingerprinter) Clear() {
	clear(f.key)
	f.key = nil
}
