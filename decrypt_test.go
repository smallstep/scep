package scep_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"

	"github.com/smallstep/pkcs7"

	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

var (
	testOIDSCEPmessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	testOIDSCEPpkiStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	testOIDSCEPsenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	testOIDSCEPrecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	testOIDSCEPtransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
	testOIDChallengePassword  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
)

// The following types mirror the PKCS#7 envelopedData structures, so that
// tests can tamper with the encrypted content of an envelope.
type testContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type testEnvelopedData struct {
	Version              int
	RecipientInfos       asn1.RawValue
	EncryptedContentInfo testEncryptedContentInfo
}

type testEncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"tag:0,optional"`
}

// tamperCiphertext replaces the encrypted content of the PKCS#7 envelope e7
// with the result of fn, which receives the ciphertext and the CBC IV.
func tamperCiphertext(t *testing.T, e7 []byte, fn func(ciphertext, iv []byte) []byte) []byte {
	t.Helper()

	var ci testContentInfo
	if _, err := asn1.Unmarshal(e7, &ci); err != nil {
		t.Fatal(err)
	}
	var ed testEnvelopedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &ed); err != nil {
		t.Fatal(err)
	}

	eci := &ed.EncryptedContentInfo
	ciphertext := append([]byte(nil), eci.EncryptedContent.Bytes...)
	iv := eci.ContentEncryptionAlgorithm.Parameters.Bytes
	eci.EncryptedContent = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: fn(ciphertext, iv)}

	inner, err := asn1.Marshal(ed)
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(testContentInfo{
		ContentType: ci.ContentType,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// newTestPKIMessage wraps the PKCS#7 envelope e7 in a signed SCEP message of
// the given type, and parses it.
func newTestPKIMessage(t *testing.T, msgType scep.MessageType, e7 []byte) *scep.PKIMessage {
	t.Helper()

	signerCert, signerKey := loadClientCredentials(t)

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}

	attrs := []pkcs7.Attribute{
		{Type: testOIDSCEPtransactionID, Value: "test-transaction"},
		{Type: testOIDSCEPmessageType, Value: msgType},
	}
	if msgType == scep.CertRep {
		attrs = append(attrs,
			pkcs7.Attribute{Type: testOIDSCEPpkiStatus, Value: scep.SUCCESS},
			pkcs7.Attribute{Type: testOIDSCEPrecipientNonce, Value: nonce},
		)
	} else {
		attrs = append(attrs, pkcs7.Attribute{Type: testOIDSCEPsenderNonce, Value: nonce})
	}

	sd, err := pkcs7.NewSignedData(e7)
	if err != nil {
		t.Fatal(err)
	}
	if err := sd.AddSigner(signerCert, signerKey, pkcs7.SignerInfoConfig{ExtraSignedAttributes: attrs}); err != nil {
		t.Fatal(err)
	}
	raw, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}

	return testParsePKIMessage(t, raw)
}

func newTestCSR(t *testing.T, key *rsa.PrivateKey, challenge string) []byte {
	t.Helper()

	csr, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "scep-test"},
		},
		ChallengePassword: challenge,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// newTestCSRWithMalformedChallenge returns a validly signed CSR that the
// standard library parses, but with a challengePassword attribute that is not
// a string, so that x509util.ParseChallengePassword fails.
func newTestCSRWithMalformedChallenge(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()

	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "scep-test"},
		//nolint:staticcheck // the deprecated Attributes field is used to create a malformed attribute
		Attributes: []pkix.AttributeTypeAndValueSET{{
			Type: testOIDChallengePassword,
			Value: [][]pkix.AttributeTypeAndValue{{
				{Type: testOIDChallengePassword, Value: "secret"},
			}},
		}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestDecryptPKIEnvelopeOpaqueErrors(t *testing.T) {
	const keyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	caCert, caKey := createCaCertWithKeyUsage(t, keyUsage)
	csrKey := newRSAKey(t, 2048)

	encrypt := func(t *testing.T, content []byte) []byte {
		t.Helper()
		e7, err := pkcs7.Encrypt(content, []*x509.Certificate{caCert})
		if err != nil {
			t.Fatal(err)
		}
		return e7
	}

	tests := []struct {
		name     string
		msgType  scep.MessageType
		envelope func(t *testing.T) []byte
		cause    string
	}{
		{
			name:    "invalid padding",
			msgType: scep.PKCSReq,
			envelope: func(t *testing.T) []byte {
				// A content length of 31 results in a single padding byte
				// (0x01) for both 8 and 16 byte block sizes. Flipping bits
				// in the previous ciphertext block changes the last
				// plaintext byte to 0x02, while the byte before it is 'A',
				// so the padding is invalid.
				e7 := encrypt(t, bytes.Repeat([]byte{'A'}, 31))
				return tamperCiphertext(t, e7, func(ciphertext, iv []byte) []byte {
					ciphertext[len(ciphertext)-len(iv)-1] ^= 0x01 ^ 0x02
					return ciphertext
				})
			},
			cause: "error decrypting encrypted pkcs7 content",
		},
		{
			name:    "ciphertext not a multiple of the block size",
			msgType: scep.PKCSReq,
			envelope: func(t *testing.T) []byte {
				// pkcs7 versions up to v0.2.3 panic on this input
				e7 := encrypt(t, bytes.Repeat([]byte{'A'}, 31))
				return tamperCiphertext(t, e7, func(ciphertext, _ []byte) []byte {
					return ciphertext[:len(ciphertext)-1]
				})
			},
			cause: "error decrypting encrypted pkcs7 content",
		},
		{
			name:    "not a CSR",
			msgType: scep.PKCSReq,
			envelope: func(t *testing.T) []byte {
				return encrypt(t, []byte("this is not a certificate request"))
			},
			cause: "parse CSR from pkiEnvelope",
		},
		{
			name:    "invalid CSR signature",
			msgType: scep.PKCSReq,
			envelope: func(t *testing.T) []byte {
				csr := newTestCSR(t, csrKey, "secret")
				// the last byte of the DER encoding is part of the signature
				csr[len(csr)-1] ^= 0xff
				parsed, err := x509.ParseCertificateRequest(csr)
				if err != nil {
					t.Fatalf("precondition: tampered CSR must still parse: %v", err)
				}
				if err := parsed.CheckSignature(); err == nil {
					t.Fatal("precondition: tampered CSR must have an invalid signature")
				}
				return encrypt(t, csr)
			},
			cause: "invalid CSR signature",
		},
		{
			name:    "malformed challenge password",
			msgType: scep.PKCSReq,
			envelope: func(t *testing.T) []byte {
				csr := newTestCSRWithMalformedChallenge(t, csrKey)
				parsed, err := x509.ParseCertificateRequest(csr)
				if err != nil {
					t.Fatalf("precondition: CSR must parse: %v", err)
				}
				if err := parsed.CheckSignature(); err != nil {
					t.Fatalf("precondition: CSR must have a valid signature: %v", err)
				}
				if _, err := x509util.ParseChallengePassword(csr); err == nil {
					t.Fatal("precondition: challenge password parsing must fail")
				}
				return encrypt(t, csr)
			},
			cause: "parse challenge password",
		},
		{
			name:    "CertRep without PKCS#7 content",
			msgType: scep.CertRep,
			envelope: func(t *testing.T) []byte {
				return encrypt(t, []byte("this is not a degenerate certificates-only message"))
			},
			cause: "failed parsing CA certificates",
		},
		{
			name:    "CertRep without certificates",
			msgType: scep.CertRep,
			envelope: func(t *testing.T) []byte {
				degenerate, err := scep.DegenerateCertificates(nil)
				if err != nil {
					t.Fatal(err)
				}
				certs, err := scep.CACerts(degenerate)
				if err != nil {
					t.Fatalf("precondition: degenerate message must parse: %v", err)
				}
				if len(certs) != 0 {
					t.Fatalf("precondition: expected no certificates, got %d", len(certs))
				}
				return encrypt(t, degenerate)
			},
			cause: "no CA certificates parsed",
		},
	}

	// all failures must be reported to callers with the same error text
	errorTexts := map[string]string{}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			msg := newTestPKIMessage(t, tt.msgType, tt.envelope(t))

			err := msg.DecryptPKIEnvelope(caCert, caKey)
			if err == nil {
				t.Fatal("expected an error")
			}
			errorTexts[tt.name] = err.Error()

			var envelopeErr *scep.PKIEnvelopeError
			if !errors.As(err, &envelopeErr) {
				t.Errorf("expected a *scep.PKIEnvelopeError, got %T", err)
			}

			if strings.Contains(err.Error(), tt.cause) {
				t.Errorf("error text %q must not reveal the cause", err.Error())
			}
			cause := errors.Unwrap(err)
			if cause == nil {
				t.Fatal("expected the error to wrap its cause")
			}
			if !strings.Contains(cause.Error(), tt.cause) {
				t.Errorf("expected cause containing %q, got %q", tt.cause, cause.Error())
			}

			if msg.CSRReqMessage != nil {
				t.Error("expected no CSRReqMessage")
			}
			if msg.CertRepMessage != nil && msg.Certificate != nil {
				t.Error("expected no CertRep certificate")
			}
		})
	}

	var first string
	for name, text := range errorTexts {
		if first == "" {
			first = text
			continue
		}
		if text != first {
			t.Errorf("%s: error text %q differs from %q", name, text, first)
		}
	}
}

func TestDecryptPKIEnvelopeNotParsed(t *testing.T) {
	cacert, cakey := loadCACredentials(t)

	// a PKIMessage that was not created by ParsePKIMessage has no PKCS#7
	// content, and must result in an error instead of a panic
	msg := &scep.PKIMessage{MessageType: scep.PKCSReq}
	err := msg.DecryptPKIEnvelope(cacert, cakey)
	if err == nil {
		t.Fatal("expected an error")
	}
	var envelopeErr *scep.PKIEnvelopeError
	if errors.As(err, &envelopeErr) {
		t.Errorf("expected a usage error, got %v", err)
	}
}

func TestDecryptPKIEnvelopeCertRep(t *testing.T) {
	const keyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	caCert, caKey := createCaCertWithKeyUsage(t, keyUsage)

	degenerate, err := scep.DegenerateCertificates([]*x509.Certificate{caCert})
	if err != nil {
		t.Fatal(err)
	}
	e7, err := pkcs7.Encrypt(degenerate, []*x509.Certificate{caCert})
	if err != nil {
		t.Fatal(err)
	}

	msg := newTestPKIMessage(t, scep.CertRep, e7)
	if err := msg.DecryptPKIEnvelope(caCert, caKey); err != nil {
		t.Fatal(err)
	}
	if msg.CertRepMessage == nil || msg.Certificate == nil {
		t.Fatal("expected a CertRep certificate")
	}
	if !msg.Certificate.Equal(caCert) {
		t.Error("unexpected CertRep certificate")
	}
}
