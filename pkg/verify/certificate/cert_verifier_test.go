// Copyright 2025 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/model-signing/pkg/logging"
	"github.com/sigstore/model-signing/pkg/modelartifact"
	"github.com/sigstore/model-signing/pkg/signing"
	signingkey "github.com/sigstore/model-signing/pkg/signing/key"
	"github.com/sigstore/model-signing/pkg/utils"
	sigstoresign "github.com/sigstore/sigstore-go/pkg/sign"
)

// TestNewCertificateVerifier tests the creation of a certificate verifier.
func TestNewCertificateVerifier(t *testing.T) {
	tests := []struct {
		name    string
		opts    CertificateVerifierOptions
		wantErr bool
	}{
		{
			name: "missing model path",
			opts: CertificateVerifierOptions{
				ModelPath:     "",
				SignaturePath: "/tmp/signature.sig",
			},
			wantErr: true,
		},
		{
			name: "missing signature path",
			opts: CertificateVerifierOptions{
				ModelPath:     "/tmp/model",
				SignaturePath: "",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewCertificateVerifier(tt.opts)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewCertificateVerifier() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestCertificateVerifier_Verify tests the Verify method.
// Note: Full integration tests require actual certificates and signatures.
func TestCertificateVerifier_Verify(t *testing.T) {
	// This is a placeholder for integration tests
	// Actual tests would require setting up test certificates and signatures
	t.Skip("Integration test - requires test certificates and signatures")

	verifier := &CertificateVerifier{
		opts: CertificateVerifierOptions{
			ModelPath:        "/path/to/test/model",
			SignaturePath:    "/path/to/test/signature.sig",
			CertificateChain: []string{"/path/to/test/cert.pem"},
			LogFingerprints:  false,
		},
		logger: logging.NewLogger(false),
	}

	_, err := verifier.Verify(context.Background())
	if err != nil {
		t.Errorf("Verify() error = %v", err)
	}
}

// generateTestCertWithUsage generates a self-signed test certificate with
// the given key usage and extended key usages.
func generateTestCertWithUsage(t *testing.T, keyUsage x509.KeyUsage, extKeyUsage []x509.ExtKeyUsage, unknownExtKeyUsage []asn1.ObjectIdentifier) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "test-cert"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:           keyUsage,
		ExtKeyUsage:        extKeyUsage,
		UnknownExtKeyUsage: unknownExtKeyUsage,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}
	return cert
}

// TestValidateSigningUsage verifies the certificate usage validation,
// including the ExtendedKeyUsage restriction: a restrictive EKU rejects
// the certificate even when the digitalSignature key usage bit is set.
func TestValidateSigningUsage(t *testing.T) {
	tests := []struct {
		name               string
		keyUsage           x509.KeyUsage
		extKeyUsage        []x509.ExtKeyUsage
		unknownExtKeyUsage []asn1.ObjectIdentifier
		wantErr            bool
		wantErrMsgContains string
	}{
		{
			name:               "serverAuth-only EKU with digitalSignature is rejected",
			keyUsage:           x509.KeyUsageDigitalSignature,
			extKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			wantErr:            true,
			wantErrMsgContains: "does not permit code signing",
		},
		{
			name:        "codeSigning EKU without digitalSignature is accepted",
			keyUsage:    0,
			extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		},
		{
			name:        "codeSigning EKU with digitalSignature is accepted",
			keyUsage:    x509.KeyUsageDigitalSignature,
			extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		},
		{
			name:     "no EKU with digitalSignature is accepted",
			keyUsage: x509.KeyUsageDigitalSignature,
		},
		{
			name:               "no EKU and no digitalSignature is rejected",
			keyUsage:           0,
			wantErr:            true,
			wantErrMsgContains: "missing DigitalSignature KeyUsage or CodeSigning ExtKeyUsage",
		},
		{
			name:        "anyExtendedKeyUsage EKU with digitalSignature is accepted",
			keyUsage:    x509.KeyUsageDigitalSignature,
			extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		},
		{
			name:               "unknown-purpose-only EKU with digitalSignature is rejected",
			keyUsage:           x509.KeyUsageDigitalSignature,
			unknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}},
			wantErr:            true,
			wantErrMsgContains: "does not permit code signing",
		},
		{
			name:        "mixed serverAuth and codeSigning EKU is accepted",
			keyUsage:    x509.KeyUsageDigitalSignature,
			extKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := generateTestCertWithUsage(t, tt.keyUsage, tt.extKeyUsage, tt.unknownExtKeyUsage)

			err := validateSigningUsage(cert)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateSigningUsage() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && tt.wantErrMsgContains != "" && !strings.Contains(err.Error(), tt.wantErrMsgContains) {
				t.Errorf("validateSigningUsage() error = %q, want it to contain %q", err.Error(), tt.wantErrMsgContains)
			}
		})
	}
}

// fixedCertProvider is a sigstore-go CertificateProvider that returns a
// pre-built certificate, allowing tests to sign bundles with certificates
// of arbitrary validity windows.
type fixedCertProvider struct {
	der []byte
}

// GetCertificate returns the pre-built DER-encoded certificate.
func (p *fixedCertProvider) GetCertificate(_ context.Context, _ sigstoresign.Keypair, _ *sigstoresign.CertificateProviderOptions) ([]byte, error) {
	return p.der, nil
}

// writeCertValidityFixtures generates a CA (valid 10 years from now), a leaf
// key, and leaf certificates with the given validity windows signed by that
// CA. Returns the CA cert path, leaf key path, and the leaf certificates.
func writeCertValidityFixtures(t *testing.T, dir string, windows ...[2]time.Time) (caPath, keyPath string, leaves []*x509.Certificate) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate CA key: %v", err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("failed to create CA certificate: %v", err)
	}
	caPath = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0644); err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate leaf key: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(dir, "leafkey.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}

	for i, window := range windows {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 2)),
			Subject:      pkix.Name{CommonName: "test-signer"},
			NotBefore:    window[0],
			NotAfter:     window[1],
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatalf("failed to create leaf certificate: %v", err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		leaves = append(leaves, leaf)
	}

	return caPath, keyPath, leaves
}

// signBundleWithCert signs the model at modelPath into a bundle at sigPath,
// using the given leaf certificate as verification material.
func signBundleWithCert(t *testing.T, modelPath, sigPath, keyPath string, leaf *x509.Certificate) {
	t.Helper()
	m, err := modelartifact.Canonicalize(modelPath, modelartifact.Options{})
	if err != nil {
		t.Fatalf("failed to canonicalize: %v", err)
	}
	payload, err := modelartifact.MarshalPayload(m)
	if err != nil {
		t.Fatalf("failed to marshal payload: %v", err)
	}

	keypair, err := signingkey.NewModelKeypair(keyPath, "")
	if err != nil {
		t.Fatalf("failed to load keypair: %v", err)
	}

	content := &sigstoresign.DSSEData{
		Data:        payload,
		PayloadType: utils.InTotoJSONPayloadType,
	}
	bndl, err := sigstoresign.Bundle(content, keypair, sigstoresign.BundleOptions{
		CertificateProvider: &fixedCertProvider{der: leaf.Raw},
		Context:             context.Background(),
	})
	if err != nil {
		t.Fatalf("failed to create bundle: %v", err)
	}
	if err := signing.WriteBundle(bndl, sigPath); err != nil {
		t.Fatalf("failed to write bundle: %v", err)
	}
}

// TestCertificateVerifier_VerifyRejectsOutOfWindowCerts verifies that
// verification rejects signing certificates that are expired or not yet
// valid at verification time (spec §8.2: the leaf certificate MUST be within
// its validity period), and accepts certificates inside their window.
func TestCertificateVerifier_VerifyRejectsOutOfWindowCerts(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name             string
		notBefore        time.Time
		notAfter         time.Time
		wantVerifyErr    bool
		wantErrSubstring string
	}{
		{"expired certificate", now.Add(-2 * time.Hour), now.Add(-time.Hour), true, "certificate has expired"},
		{"not yet valid certificate", now.Add(time.Hour), now.Add(2 * time.Hour), true, "not yet valid"},
		{"valid certificate", now.Add(-time.Hour), now.Add(time.Hour), false, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Given a model signed with a leaf certificate of the given window
			dir := t.TempDir()
			modelDir := filepath.Join(dir, "model")
			if err := os.MkdirAll(modelDir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(modelDir, "weights.bin"), []byte("model-weights-data"), 0644); err != nil {
				t.Fatal(err)
			}

			caPath, keyPath, leaves := writeCertValidityFixtures(t, dir, [2]time.Time{tc.notBefore, tc.notAfter})
			sigPath := filepath.Join(dir, "model.sig")
			signBundleWithCert(t, modelDir, sigPath, keyPath, leaves[0])

			// When verifying the bundle
			verifier, err := NewCertificateVerifier(CertificateVerifierOptions{
				ModelPath:        modelDir,
				SignaturePath:    sigPath,
				CertificateChain: []string{caPath},
			})
			if err != nil {
				t.Fatalf("failed to create verifier: %v", err)
			}
			result, err := verifier.Verify(context.Background())

			// Then out-of-window certificates are rejected, valid ones pass
			if tc.wantVerifyErr {
				if err == nil {
					t.Fatalf("expected verification to fail, got success: %q", result.Message)
				}
				if !strings.Contains(err.Error(), tc.wantErrSubstring) {
					t.Errorf("expected error containing %q, got: %v", tc.wantErrSubstring, err)
				}
			} else if err != nil {
				t.Fatalf("expected verification to succeed, got: %v", err)
			}
		})
	}
}

// generateTestCertWithURIs generates a self-signed test certificate carrying
// the given SubjectAltName URIs.
func generateTestCertWithURIs(t *testing.T, uris []string) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	parsed := make([]*url.URL, 0, len(uris))
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("failed to parse URI %q: %v", raw, err)
		}
		parsed = append(parsed, u)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-cert"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		URIs:         parsed,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}
	return cert
}

// TestValidateSANURIs verifies SAN URI pinning: every expected URI must be
// present in the certificate's SubjectAltName, an empty expectation is a
// no-op, and failures name the missing URIs.
func TestValidateSANURIs(t *testing.T) {
	tests := []struct {
		name               string
		certURIs           []string
		expected           []string
		wantErr            bool
		wantErrMsgContains string
	}{
		{
			name:     "no expectation is a no-op",
			certURIs: nil,
		},
		{
			name:     "no expectation ignores present URIs",
			certURIs: []string{"spiffe://prod/example/service"},
		},
		{
			name:     "matching URI passes",
			certURIs: []string{"spiffe://prod/example/service"},
			expected: []string{"spiffe://prod/example/service"},
		},
		{
			name:     "matching URI among several passes",
			certURIs: []string{"https://example.com/a", "spiffe://prod/example/service"},
			expected: []string{"spiffe://prod/example/service"},
		},
		{
			name:     "multiple expected URIs all present passes",
			certURIs: []string{"spiffe://prod/a", "spiffe://prod/b", "https://example.com/c"},
			expected: []string{"spiffe://prod/a", "spiffe://prod/b"},
		},
		{
			name:               "missing URI is rejected",
			certURIs:           []string{"spiffe://prod/other"},
			expected:           []string{"spiffe://prod/example/service"},
			wantErr:            true,
			wantErrMsgContains: "spiffe://prod/example/service",
		},
		{
			name:               "partially matching URIs are rejected",
			certURIs:           []string{"spiffe://prod/a"},
			expected:           []string{"spiffe://prod/a", "spiffe://prod/b"},
			wantErr:            true,
			wantErrMsgContains: "spiffe://prod/b",
		},
		{
			name:               "certificate without SAN URIs is rejected",
			certURIs:           nil,
			expected:           []string{"spiffe://prod/example/service"},
			wantErr:            true,
			wantErrMsgContains: "no SubjectAlternativeName URIs",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := generateTestCertWithURIs(t, tt.certURIs)

			err := validateSANURIs(cert, tt.expected)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateSANURIs() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && tt.wantErrMsgContains != "" && !strings.Contains(err.Error(), tt.wantErrMsgContains) {
				t.Errorf("validateSANURIs() error = %q, want it to contain %q", err.Error(), tt.wantErrMsgContains)
			}
		})
	}
}
