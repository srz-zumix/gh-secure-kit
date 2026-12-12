package localscan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// DirSource scans plain files under a directory without using git.
type DirSource struct {
	Target Target
}

// NewDirSource creates a DirSource for the given target.
func NewDirSource(t Target) *DirSource {
	return &DirSource{Target: t}
}

// Fragments implements Source.
func (s *DirSource) Fragments() ([]Fragment, error) {
	root := s.Target.RepoPath
	var frags []Fragment
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		// Skip symlinks, FIFOs, devices and other non-regular files: they can
		// block the scan or point outside the requested tree.
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("failed to read file %q: %w", path, err)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		if frag, ok := (Fragment{FilePath: rel}).withContent(string(data)); ok {
			frags = append(frags, frag)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to walk directory %q: %w", root, err)
	}
	return frags, nil
}
