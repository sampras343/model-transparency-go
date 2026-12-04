// Copyright 2026 The Sigstore Authors.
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signingkey "github.com/sigstore/model-signing/pkg/signing/key"
)

// writeCertAndKey generates an EC P-256 keypair and a self-signed certificate
// with the given validity window, writing the private key (SEC1 "EC PRIVATE
// KEY" PEM) and certificate ("CERTIFICATE" PEM) files. Returns both paths.
func writeCertAndKey(t *testing.T, dir string, notBefore, notAfter time.Time) (keyPath, certPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate EC key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-cert"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	keyPath = filepath.Join(dir, "key.pem")
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal EC private key: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}

	certPath = filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}

	return keyPath, certPath
}

// TestNewModelCertificateProvider_ValidityWindow verifies that certificates
// outside their validity window are rejected at provider construction with an
// error naming the violated bound, and that valid certificates are accepted.
func TestNewModelCertificateProvider_ValidityWindow(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		wantErr   string // empty means the provider must be constructed
	}{
		{"expired certificate", now.Add(-2 * time.Hour), now.Add(-time.Hour), "expired"},
		{"not yet valid certificate", now.Add(time.Hour), now.Add(2 * time.Hour), "not yet valid"},
		{"valid window", now.Add(-time.Hour), now.Add(time.Hour), ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Given a keypair and a certificate with the given validity window
			dir := t.TempDir()
			keyPath, certPath := writeCertAndKey(t, dir, tc.notBefore, tc.notAfter)
			keypair, err := signingkey.NewModelKeypair(keyPath, "")
			if err != nil {
				t.Fatalf("failed to load keypair: %v", err)
			}

			// When constructing the certificate provider
			provider, err := NewModelCertificateProvider(certPath, keypair)

			// Then out-of-window certificates fail, valid ones succeed
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected provider construction to succeed, got: %v", err)
				}
				if provider == nil {
					t.Fatal("expected non-nil provider")
				}
			} else {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("expected error containing %q, got: %v", tc.wantErr, err)
				}
			}
		})
	}
}
