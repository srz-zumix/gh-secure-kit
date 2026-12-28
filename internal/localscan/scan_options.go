package localscan

import (
	"fmt"
	"math"

	"github.com/spf13/pflag"
)

const (
	DefaultDecodeDepth    = 4
	DefaultGenericEntropy = 3.5
)

type ScanOptions struct {
	DecodeDepth       int
	NoGeneric         bool
	GenericEntropy    float64
	GenericEntropySet bool
	// AllowComments honors "secure-kit:allow <pattern-id>" line comments.
	AllowComments bool
	// AllowGitleaksComments honors "gitleaks:allow" line comments.
	AllowGitleaksComments bool
	// redactionEntropy applies GenericEntropy as an upper bound on the
	// default thresholds instead of replacing them.
	redactionEntropy bool
}

func (o *ScanOptions) AddFlags(flags *pflag.FlagSet) {
	flags.IntVar(&o.DecodeDepth, "decode-depth", DefaultDecodeDepth, "Maximum nested JSON, escape, and base64 decoding depth (0 disables)")
	flags.BoolVar(&o.NoGeneric, "no-generic", false, "Disable generic API key detection")
	flags.Float64Var(&o.GenericEntropy, "generic-entropy", DefaultGenericEntropy, "Minimum generic API key entropy (default: 3.5; 3.0 for hex)")
}

// AddCommentFlags registers the opt-ins for source comment allow directives.
func (o *ScanOptions) AddCommentFlags(flags *pflag.FlagSet) {
	flags.BoolVar(&o.AllowComments, "allow-comments", false, `Ignore findings of the pattern named by a "secure-kit:allow <pattern-id>" comment on the same line`)
	flags.BoolVar(&o.AllowGitleaksComments, "allow-gitleaks-comments", false, `Ignore all findings on a line with a "gitleaks:allow" comment`)
}

func (s *Scanner) Configure(options ScanOptions) error {
	if options.DecodeDepth < 0 {
		return fmt.Errorf("--decode-depth must be zero or greater")
	}
	if options.GenericEntropy < 0 || math.IsNaN(options.GenericEntropy) || math.IsInf(options.GenericEntropy, 0) {
		return fmt.Errorf("--generic-entropy must be finite and non-negative")
	}
	s.options = options
	if options.NoGeneric {
		for i := range s.Patterns {
			if s.Patterns[i].ID == GenericAPIKey {
				s.Patterns[i].Enabled = false
			}
		}
	}
	return nil
}
