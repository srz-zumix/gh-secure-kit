package localscan

import (
	"crypto/x509/pkix"
	"encoding/asn1"
)

var (
	pkcs7Data          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	pkcs7SignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	pkcs7EnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	pkcs7EncryptedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
)

// isPKCS12 recognizes the DER-encoded PFX envelopes defined by RFC 7292.
// It does not decrypt bags or verify a MAC or signature.
func isPKCS12(data []byte) bool {
	pfx, ok := derContainer(data, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return false
	}
	var version int
	fields, err := asn1.Unmarshal(pfx, &version)
	if err != nil || version != 3 {
		return false
	}
	var authSafe asn1.RawValue
	macData, err := asn1.Unmarshal(fields, &authSafe)
	if err != nil {
		return false
	}
	oid, content, ok := pkcs7ContentInfo(authSafe.FullBytes)
	if !ok {
		return false
	}
	switch {
	case oid.Equal(pkcs7Data):
		if len(macData) != 0 && !isPKCS12MacData(macData) {
			return false
		}
	case oid.Equal(pkcs7SignedData):
		if len(macData) != 0 {
			return false
		}
		content, ok = signedPKCS7Content(content)
		if !ok {
			return false
		}
	default:
		return false
	}

	var safe []byte
	if rest, err := asn1.Unmarshal(content, &safe); err != nil || len(rest) != 0 {
		return false
	}
	contents, ok := derContainer(safe, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return false
	}
	for len(contents) > 0 {
		var info asn1.RawValue
		contents, err = asn1.Unmarshal(contents, &info)
		if err != nil {
			return false
		}
		oid, payload, ok := pkcs7ContentInfo(info.FullBytes)
		if !ok {
			return false
		}
		switch {
		case oid.Equal(pkcs7Data):
			var bags []byte
			if rest, err := asn1.Unmarshal(payload, &bags); err != nil || len(rest) != 0 {
				return false
			}
			if _, ok := derContainer(bags, asn1.ClassUniversal, asn1.TagSequence); !ok {
				return false
			}
		case oid.Equal(pkcs7EncryptedData), oid.Equal(pkcs7EnvelopedData):
			if !isPKCS7EncryptedContent(payload, oid.Equal(pkcs7EnvelopedData)) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func derContainer(data []byte, class, tag int) ([]byte, bool) {
	var value asn1.RawValue
	rest, err := asn1.Unmarshal(data, &value)
	return value.Bytes, err == nil && len(rest) == 0 && value.Class == class && value.Tag == tag && value.IsCompound
}

func pkcs7ContentInfo(data []byte) (asn1.ObjectIdentifier, []byte, bool) {
	fields, ok := derContainer(data, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return nil, nil, false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(fields, &oid)
	if err != nil {
		return nil, nil, false
	}
	content, ok := derContainer(rest, asn1.ClassContextSpecific, 0)
	return oid, content, ok && len(content) != 0
}

func isPKCS7EncryptedContent(data []byte, enveloped bool) bool {
	fields, ok := derContainer(data, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return false
	}
	var version int
	fields, err := asn1.Unmarshal(fields, &version)
	if err != nil || version < 0 {
		return false
	}
	if enveloped {
		// CMS EnvelopedData can have an implicitly tagged originatorInfo [0].
		var field asn1.RawValue
		fields, err = asn1.Unmarshal(fields, &field)
		if err == nil && field.Class == asn1.ClassContextSpecific && field.Tag == 0 && field.IsCompound {
			fields, err = asn1.Unmarshal(fields, &field)
		}
		if err != nil || field.Class != asn1.ClassUniversal || field.Tag != asn1.TagSet || !field.IsCompound || len(field.Bytes) == 0 {
			return false
		}
	}
	var info asn1.RawValue
	fields, err = asn1.Unmarshal(fields, &info)
	if err != nil {
		return false
	}
	if len(fields) != 0 {
		// CMS permits optional unprotected attributes [1] after the content info.
		if _, ok := derContainer(fields, asn1.ClassContextSpecific, 1); !ok {
			return false
		}
	}
	infoFields, ok := derContainer(info.FullBytes, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return false
	}
	var oid asn1.ObjectIdentifier
	infoFields, err = asn1.Unmarshal(infoFields, &oid)
	if err != nil || !oid.Equal(pkcs7Data) {
		return false
	}
	var algorithm pkix.AlgorithmIdentifier
	infoFields, err = asn1.Unmarshal(infoFields, &algorithm)
	if err != nil {
		return false
	}
	if len(infoFields) == 0 {
		return true
	}
	var ciphertext asn1.RawValue
	rest, err := asn1.Unmarshal(infoFields, &ciphertext)
	return err == nil && len(rest) == 0 && ciphertext.Class == asn1.ClassContextSpecific && ciphertext.Tag == 0 && !ciphertext.IsCompound
}

func isPKCS12MacData(data []byte) bool {
	fields, ok := derContainer(data, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return false
	}
	var digest asn1.RawValue
	fields, err := asn1.Unmarshal(fields, &digest)
	if err != nil {
		return false
	}
	digestFields, ok := derContainer(digest.FullBytes, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return false
	}
	var algorithm pkix.AlgorithmIdentifier
	tail, err := asn1.Unmarshal(digestFields, &algorithm)
	if err != nil {
		return false
	}
	var sum, salt []byte
	if rest, err := asn1.Unmarshal(tail, &sum); err != nil || len(rest) != 0 || len(sum) == 0 {
		return false
	}
	fields, err = asn1.Unmarshal(fields, &salt)
	if err != nil || len(salt) == 0 {
		return false
	}
	if len(fields) == 0 {
		return true
	}
	var iterations int
	rest, err := asn1.Unmarshal(fields, &iterations)
	return err == nil && len(rest) == 0 && iterations > 0
}

func signedPKCS7Content(data []byte) ([]byte, bool) {
	fields, ok := derContainer(data, asn1.ClassUniversal, asn1.TagSequence)
	if !ok {
		return nil, false
	}
	var version int
	fields, err := asn1.Unmarshal(fields, &version)
	if err != nil || version < 1 {
		return nil, false
	}
	var algorithms, info asn1.RawValue
	fields, err = asn1.Unmarshal(fields, &algorithms)
	if err != nil || algorithms.Class != asn1.ClassUniversal || algorithms.Tag != asn1.TagSet || !algorithms.IsCompound {
		return nil, false
	}
	fields, err = asn1.Unmarshal(fields, &info)
	if err != nil {
		return nil, false
	}
	oid, content, ok := pkcs7ContentInfo(info.FullBytes)
	if !ok || !oid.Equal(pkcs7Data) {
		return nil, false
	}
	// SignedData may have implicitly tagged certificates [0] and CRLs [1].
	for _, tag := range []byte{0xa0, 0xa1} {
		if len(fields) > 0 && fields[0] == tag {
			var skipped asn1.RawValue
			fields, err = asn1.Unmarshal(fields, &skipped)
			if err != nil {
				return nil, false
			}
		}
	}
	_, ok = derContainer(fields, asn1.ClassUniversal, asn1.TagSet)
	return content, ok
}
