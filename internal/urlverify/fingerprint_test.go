package urlverify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFingerprinterHMACVectorAndKeyRotation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	fingerprinter := newHMACFingerprinter(append([]byte(nil), key...))
	defer fingerprinter.Clear()

	fingerprint, algorithm, keyID := fingerprinter.Calculate("xoxb-test-value")
	if fingerprint != "35bf23450a3394b3ade657e72fbed7c4ab9d11a8e193b65390ab8ac170d2b7ab" ||
		algorithm != "hmac-sha256-v1" || keyID != "ba0a1974d6bdc60a" {
		t.Fatalf("Calculate() = %q, %q, %q", fingerprint, algorithm, keyID)
	}
	again, _, _ := fingerprinter.Calculate("xoxb-test-value")
	if again != fingerprint {
		t.Fatalf("same key and secret produced %q after %q", again, fingerprint)
	}

	rotated := newHMACFingerprinter([]byte("fedcba9876543210fedcba9876543210"))
	defer rotated.Clear()
	rotatedFingerprint, _, rotatedKeyID := rotated.Calculate("xoxb-test-value")
	if rotatedFingerprint == fingerprint || rotatedKeyID == keyID {
		t.Fatal("rotated key produced the same fingerprint or key ID")
	}
}

func TestLoadFingerprinterTrimsExactlyOneLineEnding(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef" // gitleaks:allow (synthetic test fixture)
	t.Setenv("GSK_TEST_FINGERPRINT_KEY", key+"\r\n")
	base, _, err := LoadFingerprinter(FingerprintHMACSHA256, "GSK_TEST_FINGERPRINT_KEY", "")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Clear()
	wantFingerprint, _, wantKeyID := base.Calculate("xoxb-test-value")

	for _, suffix := range []string{"", "\n", "\r\n"} {
		t.Run(strings.ReplaceAll(suffix, "\n", "LF"), func(t *testing.T) {
			t.Setenv("GSK_TEST_FINGERPRINT_KEY", key+suffix)
			fingerprinter, _, err := LoadFingerprinter(FingerprintHMACSHA256, "GSK_TEST_FINGERPRINT_KEY", "")
			if err != nil {
				t.Fatal(err)
			}
			defer fingerprinter.Clear()
			got, _, keyID := fingerprinter.Calculate("xoxb-test-value")
			if got != wantFingerprint || keyID != wantKeyID {
				t.Fatalf("fingerprint/key ID = %q/%q, want %q/%q", got, keyID, wantFingerprint, wantKeyID)
			}
		})
	}

	for _, suffix := range []string{"\n\n", "\r", " ", "\t"} {
		t.Run("preserved-"+strings.ReplaceAll(suffix, "\n", "LF"), func(t *testing.T) {
			t.Setenv("GSK_TEST_FINGERPRINT_KEY", key+suffix)
			fingerprinter, _, err := LoadFingerprinter(FingerprintHMACSHA256, "GSK_TEST_FINGERPRINT_KEY", "")
			if err != nil {
				t.Fatal(err)
			}
			defer fingerprinter.Clear()
			got, _, keyID := fingerprinter.Calculate("xoxb-test-value")
			if got == wantFingerprint || keyID == wantKeyID {
				t.Fatalf("suffix %q was not retained in the key", suffix)
			}
		})
	}
}

func TestLoadFingerprinterValidatesKeySourcesAndSize(t *testing.T) {
	for _, test := range []struct {
		name, method, env, file string
	}{
		{name: "unknown method", method: "unknown"},
		{name: "hmac without key", method: FingerprintHMACSHA256},
		{name: "both sources", method: FingerprintHMACSHA256, env: "KEY", file: "key"},
		{name: "key with sha", method: FingerprintSHA256, env: "KEY"},
		{name: "key with none", method: FingerprintNone, file: "key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := LoadFingerprinter(test.method, test.env, test.file); err == nil {
				t.Fatal("LoadFingerprinter() accepted invalid options")
			}
		})
	}

	t.Setenv("GSK_TEST_FINGERPRINT_KEY", "")
	if _, _, err := LoadFingerprinter(FingerprintHMACSHA256, "GSK_TEST_FINGERPRINT_KEY", ""); err == nil {
		t.Fatal("LoadFingerprinter() accepted an empty environment key")
	}
	t.Setenv("GSK_TEST_FINGERPRINT_KEY", "short")
	if _, _, err := LoadFingerprinter(FingerprintHMACSHA256, "GSK_TEST_FINGERPRINT_KEY", ""); err == nil {
		t.Fatal("LoadFingerprinter() accepted a short environment key")
	}
	if _, _, err := LoadFingerprinter(FingerprintHMACSHA256, "MISSING_GSK_TEST_FINGERPRINT_KEY", ""); err == nil {
		t.Fatal("LoadFingerprinter() accepted a missing environment key")
	}

	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("k", maxFingerprintKeyFile+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadFingerprinter(FingerprintHMACSHA256, "", keyFile); err == nil {
		t.Fatal("LoadFingerprinter() accepted a key file larger than 4 KiB")
	}
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("k", maxFingerprintKeyFile)), 0o600); err != nil {
		t.Fatal(err)
	}
	fingerprinter, _, err := LoadFingerprinter(FingerprintHMACSHA256, "", keyFile)
	if err != nil {
		t.Fatalf("LoadFingerprinter() rejected a 4-KiB key file: %v", err)
	}
	fingerprinter.Clear()

	directory := t.TempDir()
	if _, _, err := LoadFingerprinter(FingerprintHMACSHA256, "", directory); err == nil {
		t.Fatal("LoadFingerprinter() accepted a directory as a key file")
	}
}

func TestLoadFingerprinterDefaultsToNone(t *testing.T) {
	fingerprinter, warned, err := LoadFingerprinter("", "", "")
	if err != nil || warned {
		t.Fatalf("LoadFingerprinter() warning/error = %v/%v", warned, err)
	}
	defer fingerprinter.Clear()
	if digest, algorithm, _ := fingerprinter.Calculate("synthetic-value"); digest != "" || algorithm != FingerprintNone {
		t.Fatalf("default fingerprint = %q/%q", digest, algorithm)
	}
}

func TestLoadFingerprinterWarnsForPermissiveKeyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission warning is not supported on Windows")
	}
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("k", minFingerprintKeyBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	fingerprinter, warned, err := LoadFingerprinter(FingerprintHMACSHA256, "", keyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer fingerprinter.Clear()
	if !warned {
		t.Fatal("permissive key file did not request a warning")
	}
}

func TestFingerprintOutputMetadataAndNoneMode(t *testing.T) {
	secret := "synthetic-secret"
	none := &Fingerprinter{method: FingerprintNone}
	digest, algorithm, keyID := none.Calculate(secret)
	if digest != "" || algorithm != FingerprintNone || keyID != "" {
		t.Fatalf("none fingerprint = %q, %q, %q", digest, algorithm, keyID)
	}

	result := Result{
		InputIndex:           1,
		DetectionStatus:      StatusMatched,
		VerificationStatus:   "not_requested",
		Fingerprint:          digest,
		FingerprintAlgorithm: algorithm,
		FingerprintKeyID:     keyID,
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"fingerprint":`) || strings.Contains(string(encoded), `"fingerprint_key_id":`) ||
		!strings.Contains(string(encoded), `"fingerprint_algorithm":"none"`) {
		t.Fatalf("none-mode JSON fields = %s", encoded)
	}
}

func TestValidateOptionsRejectsFingerprintConfigurationBeforeScanning(t *testing.T) {
	options := VerifyOptions{OutputFormat: "table", MaxConcurrency: 1, FingerprintMethod: FingerprintHMACSHA256}
	urls := []string{"https://github.com/example/repo/blob/main/file.txt"}
	if err := ValidateOptions(options, urls, "", ""); err == nil {
		t.Fatal("ValidateOptions() accepted HMAC without a key source")
	}
	options.FingerprintKeyEnv = "GSK_TEST_FINGERPRINT_KEY"
	if err := ValidateOptions(options, urls, "", ""); err != nil {
		t.Fatalf("ValidateOptions() rejected a valid HMAC key source: %v", err)
	}
}
