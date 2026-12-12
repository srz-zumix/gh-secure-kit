package urlverify

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"testing"

	"github.com/srz-zumix/gh-secure-kit/internal/localscan"
)

var (
	pkcs7Data          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	pkcs7SignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	pkcs7EnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	pkcs7EncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
)

func TestIsPKCS12(t *testing.T) {
	data := testAuthenticatedSafe(t)
	type signedData struct {
		Version    int
		Algorithms []asn1.RawValue `asn1:"set"`
		Content    asn1.RawValue
		Signers    []asn1.RawValue `asn1:"set"`
	}
	signed := testPKCS7(t, pkcs7SignedData, testDER(t, signedData{Version: 1, Content: data}))
	detachedInfo := asn1.RawValue{FullBytes: testDER(t, struct{ Type asn1.ObjectIdentifier }{pkcs7Data})}
	detached := testPKCS7(t, pkcs7SignedData, testDER(t, signedData{Version: 1, Content: detachedInfo}))
	pfx := testPKCS12(t)
	for _, test := range []struct {
		name string
		data []byte
		want bool
	}{
		{"with MAC", pfx, true},
		{"OpenSSL certificate-only export", testCertificatePFX(t), true},
		{"no MAC", testPFX(t, 3, data), true},
		{"signed content", testPFX(t, 3, signed), true},
		{"signed content without encapsulated payload", testPFX(t, 3, detached), false},
		{"PKCS7 only", data.FullBytes, false},
		{"wrong version", testPFX(t, 2, data), false},
		{"wrong outer content type", testPFX(t, 3, testPKCS7(t, pkcs7EnvelopedData, data.FullBytes)), false},
		{"wrong safe contents type", testPFX(t, 3, testPKCS7(t, pkcs7Data, testDER(t, []byte("not ASN.1")))), false},
		{"malformed encrypted safe", testPFX(t, 3, testEncapsulatedSafe(t, testPKCS7(t, pkcs7EncryptedData, testDER(t, struct{ Version int }{})))), false},
		{"malformed enveloped safe", testPFX(t, 3, testEncapsulatedSafe(t, testPKCS7(t, pkcs7EnvelopedData, testDER(t, struct{ Version int }{})))), false},
		{"invalid MAC", testPFX(t, 3, data, asn1.RawValue{FullBytes: testDER(t, 1)}), false},
		{"truncated", pfx[:len(pfx)-1], false},
		{"trailing data", append(append([]byte(nil), pfx...), 0), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := localscan.ClassifyKeyFile("fixture", test.data) == "pkcs12"; got != test.want {
				t.Errorf("isPKCS12() = %t, want %t", got, test.want)
			}
		})
	}
}

func testCertificatePFX(t *testing.T) []byte {
	t.Helper()
	// OpenSSL export of a synthetic certificate with an encrypted SafeContents
	// and no private key (pkcs12 -export -nokeys).
	const fixture = `MIICZwIBAzCCAhUGCSqGSIb3DQEHAaCCAgYEggICMIIB/jCCAfoGCSqGSIb3DQEH
BqCCAeswggHnAgEAMIIB4AYJKoZIhvcNAQcBMF8GCSqGSIb3DQEFDTBSMDEGCSqG
SIb3DQEFDDAkBBDQ4PYiz9AuTuItyTpHrqlbAgIIADAMBggqhkiG9w0CCQUAMB0G
CWCGSAFlAwQBKgQQn3KBa5MV1hDCqmDCplW9m4CCAXCzxu7Im3AN1RZs3zp/fQOj
o81An3Lbx5uohjDQJfGCqciqNVJYW5G4o5f1GuN3PMwycGuzAD0H00Um3ra3rqSc
qqCW/dcg1ik/dFYBLrcuPb2GnzbTO5kNN9WZyFNIJZgot+NXODdb7sZZ3vayvxqP
TbH9Nr3AT3B2UmX5MUW2afsX2FXEFczQvNUPnUVEi9Mx38YKm0MVgpAbR8aV0+TF
9j6MdU5CZV2bCNrUDgXxsVUjIFzLX2hMe4Z5OjQMSmFPNJsfAxt7e5tlRUryX9PD
VLao74/wmZjtrsn/4QQeL82rsxabOtfcWvdahsxmLzENNvQDRAH5jgX4zAmSEVR8
AsYorqpNNowfiTSFE8yOUoCRNkdfcM1RFoVRC/2Ds+TjJySZ98FcCYV4HhLwO6H1
KQx65eBFEEEuZeB3LIuMk8LeFM8qIeEtrfVy5YhOfY2wwgZi8WkEx8+jEc0dMl3w
OVK8FSSM9HKCbJonLFlF9DBJMDEwDQYJYIZIAWUDBAIBBQAEIHScAdI4ALNgOr1b
5ebfQUmOQEIjmKG+awjDaywLJ+dIBBBcRwGX2hkzRNgQa5JvYPQ7AgIIAA==`
	pfx, err := base64.StdEncoding.DecodeString(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return pfx
}

func testPKCS12(t *testing.T) []byte {
	t.Helper()
	type digestInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		Sum       []byte
	}
	mac := testDER(t, struct {
		Digest     digestInfo
		Salt       []byte
		Iterations int
	}{
		Digest: digestInfo{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
			Sum:       make([]byte, 32),
		},
		Salt: []byte("test-salt"), Iterations: 2048,
	})
	return testPFX(t, 3, testAuthenticatedSafe(t), asn1.RawValue{FullBytes: mac})
}

func testAuthenticatedSafe(t *testing.T) asn1.RawValue {
	t.Helper()
	emptyBags := testDER(t, struct{}{})
	return testEncapsulatedSafe(t, testPKCS7(t, pkcs7Data, testDER(t, emptyBags)))
}

func testEncapsulatedSafe(t *testing.T, info asn1.RawValue) asn1.RawValue {
	t.Helper()
	return testPKCS7(t, pkcs7Data, testDER(t, testDER(t, []asn1.RawValue{info})))
}

func testPFX(t *testing.T, version int, info asn1.RawValue, rest ...asn1.RawValue) []byte {
	t.Helper()
	fields := []asn1.RawValue{{FullBytes: testDER(t, version)}, info}
	return testDER(t, append(fields, rest...))
}

func testPKCS7(t *testing.T, oid asn1.ObjectIdentifier, content []byte) asn1.RawValue {
	t.Helper()
	return asn1.RawValue{FullBytes: testDER(t, struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}{oid, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: content}})}
}

func testDER(t *testing.T, value any) []byte {
	t.Helper()
	data, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
