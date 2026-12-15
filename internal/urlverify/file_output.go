package urlverify

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func ValidateOutputPath(outputPath, inputPath string, overwrite bool) (returnErr error) {
	return validateOutputPath(outputPath, inputPath, "", overwrite)
}

// ValidateOutputPathWithFingerprintKey also protects the configured HMAC key file.
func ValidateOutputPathWithFingerprintKey(outputPath, inputPath, keyFilePath string, overwrite bool) error {
	return validateOutputPath(outputPath, inputPath, keyFilePath, overwrite)
}

func validateOutputPath(outputPath, inputPath, keyFilePath string, overwrite bool) (returnErr error) {
	if outputPath == "" {
		return nil
	}
	target, err := resolveOutputPath(outputPath)
	if err != nil {
		return fmt.Errorf("output path is not a safe file path")
	}
	root, err := os.OpenRoot(filepath.Dir(target))
	if err != nil {
		return fmt.Errorf("output directory cannot be opened safely")
	}
	defer func() {
		if err := root.Close(); err != nil && returnErr == nil {
			returnErr = fmt.Errorf("failed to close output directory")
		}
	}()
	return validateOutputTarget(root, filepath.Base(target), inputPath, keyFilePath, overwrite)
}

func validateOutputTarget(root *os.Root, target, inputPath, keyFilePath string, overwrite bool) error {
	outputInfo, err := root.Lstat(target)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("output path cannot be inspected")
	}
	if err == nil {
		if outputInfo.Mode()&os.ModeSymlink != 0 || !outputInfo.Mode().IsRegular() {
			return fmt.Errorf("output path must be a regular file")
		}
		if inputPath != "" {
			inputInfo, inputErr := os.Stat(inputPath)
			if inputErr == nil && os.SameFile(inputInfo, outputInfo) {
				return fmt.Errorf("output path must not refer to the input file")
			}
			if inputErr != nil && !os.IsNotExist(inputErr) {
				return fmt.Errorf("input and output paths cannot be compared safely")
			}
		}
		if keyFilePath != "" {
			keyInfo, keyErr := os.Stat(keyFilePath)
			if keyErr == nil && os.SameFile(keyInfo, outputInfo) {
				return fmt.Errorf("output path must not refer to the fingerprint key file")
			}
			if keyErr != nil && !os.IsNotExist(keyErr) {
				return fmt.Errorf("output and fingerprint key paths cannot be compared safely")
			}
		}
		if !overwrite {
			return fmt.Errorf("output file already exists; use --overwrite to replace it")
		}
	}
	return nil
}

func WriteResultsFile(outputPath, inputPath string, overwrite bool, format string, results []Result) (returnErr error) {
	return WriteResultsFileWithFingerprint(outputPath, inputPath, "", overwrite, format, results, FingerprintNone, "")
}

// WriteResultsFileWithFingerprint atomically publishes results without replacing the key file.
func WriteResultsFileWithFingerprint(outputPath, inputPath, keyFilePath string, overwrite bool, format string, results []Result, method, keyID string) (returnErr error) {
	if outputPath == "" {
		return fmt.Errorf("output path is required")
	}
	if err := ValidateOutputPathWithFingerprintKey(outputPath, inputPath, keyFilePath, overwrite); err != nil {
		return err
	}
	target, err := resolveOutputPath(outputPath)
	if err != nil {
		return fmt.Errorf("output path is not a safe file path")
	}
	root, err := os.OpenRoot(filepath.Dir(target))
	if err != nil {
		return fmt.Errorf("output directory cannot be opened safely")
	}
	defer func() {
		if err := root.Close(); err != nil && returnErr == nil {
			returnErr = fmt.Errorf("failed to close output directory")
		}
	}()
	targetName := filepath.Base(target)
	if err := validateOutputTarget(root, targetName, inputPath, keyFilePath, overwrite); err != nil {
		return err
	}
	temp, tempName, err := createTempOutput(root)
	if err != nil {
		return err
	}
	defer func() {
		if tempName == "" {
			return
		}
		if err := root.Remove(tempName); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErr := fmt.Errorf("failed to clean temporary output file")
			if returnErr == nil {
				returnErr = cleanupErr
			} else {
				returnErr = fmt.Errorf("%w; %v", returnErr, cleanupErr)
			}
		}
	}()
	closeWithError := func(message string) error {
		if err := temp.Close(); err != nil {
			return fmt.Errorf("%s; failed to close output file", message)
		}
		return fmt.Errorf("%s", message)
	}
	if err := temp.Chmod(0o600); err != nil {
		return closeWithError("failed to secure output file")
	}
	if err := RenderResultsWithFingerprint(temp, format, results, method, keyID); err != nil {
		return closeWithError(err.Error())
	}
	if err := temp.Sync(); err != nil {
		return closeWithError("failed to write output file")
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("failed to close output file")
	}

	if overwrite {
		err = root.Rename(tempName, targetName)
	} else {
		err = root.Link(tempName, targetName)
		if err == nil {
			if removeErr := root.Remove(tempName); removeErr != nil {
				return fmt.Errorf("failed to finalize output file")
			}
			tempName = ""
		}
	}
	if err != nil {
		return fmt.Errorf("failed to publish output file")
	}
	tempName = ""
	return nil
}

func createTempOutput(root *os.Root) (*os.File, string, error) {
	for range 10 {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, "", fmt.Errorf("failed to create output file")
		}
		name := fmt.Sprintf(".gh-secure-kit-output-%x", random)
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", fmt.Errorf("failed to create output file")
		}
		return file, name, nil
	}
	return nil, "", fmt.Errorf("failed to create output file")
}

func resolveOutputPath(outputPath string) (string, error) {
	absolute, err := filepath.Abs(outputPath)
	if err != nil {
		return "", err
	}
	base := filepath.Base(absolute)
	if base == "." || base == ".." || base == string(filepath.Separator) || base == "" {
		return "", fmt.Errorf("output path does not name a file")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("output parent is not a directory")
	}
	return filepath.Join(parent, base), nil
}
