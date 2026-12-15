package urlverify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteResultsFileUsesPrivatePermissions(t *testing.T) {
	output := filepath.Join(t.TempDir(), "results.json")
	if err := WriteResultsFile(output, "", false, "json", []Result{{InputIndex: 1, DetectionStatus: StatusNoMatch}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("output mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteResultsFileRequiresOverwriteAndReplacesExistingFile(t *testing.T) {
	output := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(output, []byte("existing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteResultsFile(output, "", false, "json", []Result{{DetectionStatus: StatusNoMatch}}); err == nil {
		t.Fatal("WriteResultsFile() overwrote an existing file without permission")
	}
	got, err := os.ReadFile(output)
	if err != nil || string(got) != "existing" {
		t.Fatalf("output after rejected overwrite = %q, error %v", got, err)
	}
	if err := WriteResultsFile(output, "", true, "json", []Result{{DetectionStatus: StatusNoMatch}}); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) == "existing" || !strings.Contains(string(got), StatusNoMatch) {
		t.Fatalf("overwrite did not publish rendered results: %q", got)
	}
	info, err := os.Stat(output)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("overwritten output mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteResultsFilePreservesExistingOutputWhenRenderingFails(t *testing.T) {
	directory := t.TempDir()
	output := filepath.Join(directory, "results.json")
	if err := os.WriteFile(output, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteResultsFile(output, "", true, "unsupported", nil); err == nil {
		t.Fatal("WriteResultsFile() succeeded with an unsupported format")
	}
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "existing" {
		t.Fatalf("existing output changed to %q", got)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(output) {
		t.Fatalf("temporary output was not cleaned up: %v", entries)
	}
}

func TestValidateOutputPathRejectsExistingTargetsAndInputAliases(t *testing.T) {
	directory := t.TempDir()
	input := filepath.Join(directory, "input.json")
	output := filepath.Join(directory, "output.json")
	if err := os.WriteFile(input, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Link(input, output); err != nil {
		t.Fatal(err)
	}
	if err := ValidateOutputPath(output, input, true); err == nil {
		t.Fatal("ValidateOutputPath() accepted a hard-link alias of the input")
	}
	if err := ValidateOutputPath(output, "", false); err == nil {
		t.Fatal("ValidateOutputPath() accepted an existing file without overwrite")
	}
}

func TestWriteResultsFileRejectsFingerprintKeyAlias(t *testing.T) {
	directory := t.TempDir()
	keyFile := filepath.Join(directory, "fingerprint.key")
	output := filepath.Join(directory, "results.json")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("k", minFingerprintKeyBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keyFile, output); err != nil {
		t.Fatal(err)
	}
	if err := WriteResultsFileWithFingerprint(output, "", keyFile, true, "json", nil, FingerprintHMACSHA256, "ba0a1974d6bdc60a"); err == nil {
		t.Fatal("WriteResultsFileWithFingerprint() overwrote a fingerprint key alias")
	}
	got, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != strings.Repeat("k", minFingerprintKeyBytes) {
		t.Fatal("fingerprint key changed after rejected output")
	}
}

func TestValidateOutputPathRejectsSymlinkTargets(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target.json")
	link := filepath.Join(directory, "link.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if err := ValidateOutputPath(link, "", true); err == nil {
		t.Fatal("ValidateOutputPath() accepted a symlink target")
	}
}

func TestWriteResultsFileResolvesSymlinkedParentDirectory(t *testing.T) {
	directory := t.TempDir()
	targetDirectory := filepath.Join(directory, "target")
	if err := os.Mkdir(targetDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(directory, "linked")
	if err := os.Symlink(targetDirectory, parentLink); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	output := filepath.Join(parentLink, "results.json")
	if err := WriteResultsFile(output, "", false, "json", []Result{{DetectionStatus: StatusNoMatch}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(targetDirectory, "results.json")); err != nil {
		t.Fatalf("output was not created in the resolved directory: %v", err)
	}
}
