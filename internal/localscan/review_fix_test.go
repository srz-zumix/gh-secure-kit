package localscan

import "testing"

func TestCurlCredentialAfterRedirection(t *testing.T) {
	for _, in := range []string{
		"curl >/dev/null --user alice:q7Xm3N9:Kp https://example.invalid",
		"curl > out.txt 2>&1 --user alice:q7Xm3N9:Kp https://example.invalid",
		"curl -u alice:q7Xm3N9:Kp <in.txt https://example.invalid",
	} {
		if !ContainsCurlCredential(in) {
			t.Errorf("expected credential in %q", in)
		}
	}
}

func TestForRedactionKeepsPermissiveEntropy(t *testing.T) {
	s, err := NewScanner(nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Configure(ScanOptions{DecodeDepth: DefaultDecodeDepth, GenericEntropy: 0, GenericEntropySet: true}); err != nil {
		t.Fatal(err)
	}
	text := "session_key=q7q7q7q7q7q7q7q7"
	if len(s.ScanFragment(Fragment{FilePath: "x.env", Content: text})) == 0 {
		t.Fatal("scan did not detect sample")
	}
	if !s.ForRedaction().ContainsDecodedSecret(`{"session_key":"q7q7q7q7q7q7q7q7"}`) {
		t.Fatal("redaction scanner missed value detected by scan")
	}
}
