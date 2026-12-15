package localscan

import (
	"errors"

	"github.com/srz-zumix/go-gh-extension/pkg/logger"
)

// FallbackSource scans with Primary, switching to Fallback when the local
// repository does not hold the requested content, for example in a shallow CI
// checkout.
type FallbackSource struct {
	Primary  Source
	Fallback Source
}

// NewFallbackSource creates a FallbackSource.
func NewFallbackSource(primary, fallback Source) *FallbackSource {
	return &FallbackSource{Primary: primary, Fallback: fallback}
}

// Fragments implements Source.
func (s *FallbackSource) Fragments() ([]Fragment, error) {
	frags, err := s.Primary.Fragments()
	if err == nil || !errors.Is(err, ErrLocalContentMissing) {
		return frags, err
	}
	logger.Debug("content missing from the local repository, falling back to the remote source", "error", err)
	return s.Fallback.Fragments()
}

// StreamFragments implements FragmentStreamer. It falls back only when the
// primary source fails before yielding anything, so content already scanned
// from the primary source is never scanned again.
func (s *FallbackSource) StreamFragments(yield func(Fragment) error) error {
	yielded := false
	err := streamSource(s.Primary, func(f Fragment) error {
		yielded = true
		return yield(f)
	})
	if err == nil || yielded || !errors.Is(err, ErrLocalContentMissing) {
		return err
	}
	logger.Debug("content missing from the local repository, falling back to the remote source", "error", err)
	return streamSource(s.Fallback, yield)
}

func streamSource(src Source, yield func(Fragment) error) error {
	if streamer, ok := src.(FragmentStreamer); ok {
		return streamer.StreamFragments(yield)
	}
	frags, err := src.Fragments()
	if err != nil {
		return err
	}
	for _, frag := range frags {
		if err := yield(frag); err != nil {
			return err
		}
	}
	return nil
}
