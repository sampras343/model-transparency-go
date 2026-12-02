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
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/model-signing/pkg/logging"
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
