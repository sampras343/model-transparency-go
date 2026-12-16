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

package key

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	signkey "github.com/sigstore/model-signing/pkg/signing/key"
)

func TestNewKeyVerifier_MissingModelPath(t *testing.T) {
	tmpDir := t.TempDir()
	sigFile := filepath.Join(tmpDir, "sig.json")
	keyFile := filepath.Join(tmpDir, "key.pub")

	// Create dummy files
	if err := os.WriteFile(sigFile, []byte("{}"), 0644); err != nil {
		t.Fatalf("Failed to create signature file: %v", err)
	}
	if err := os.WriteFile(keyFile, []byte("dummy"), 0644); err != nil {
		t.Fatalf("Failed to create key file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:     "/nonexistent/model",
		SignaturePath: sigFile,
		PublicKeyPath: keyFile,
	}

	_, err := NewKeyVerifier(opts)
	if err == nil {
		t.Error("Expected error for nonexistent model path, got nil")
	}
}

func TestNewKeyVerifier_MissingSignature(t *testing.T) {
	tmpDir := t.TempDir()
	modelDir := filepath.Join(tmpDir, "model")
	keyFile := filepath.Join(tmpDir, "key.pub")

	if err := os.MkdirAll(modelDir, 0755); err != nil {
		t.Fatalf("Failed to create model directory: %v", err)
	}
	if err := os.WriteFile(keyFile, []byte("dummy"), 0644); err != nil {
		t.Fatalf("Failed to create key file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:     modelDir,
		SignaturePath: "/nonexistent/sig.json",
		PublicKeyPath: keyFile,
	}

	_, err := NewKeyVerifier(opts)
	if err == nil {
		t.Error("Expected error for nonexistent signature file, got nil")
	}
}

func TestNewKeyVerifier_MissingPublicKey(t *testing.T) {
	tmpDir := t.TempDir()
	modelDir := filepath.Join(tmpDir, "model")
	sigFile := filepath.Join(tmpDir, "sig.json")

	if err := os.MkdirAll(modelDir, 0755); err != nil {
		t.Fatalf("Failed to create model directory: %v", err)
	}
	if err := os.WriteFile(sigFile, []byte("{}"), 0644); err != nil {
		t.Fatalf("Failed to create signature file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:     modelDir,
		SignaturePath: sigFile,
		PublicKeyPath: "/nonexistent/key.pub",
	}

	_, err := NewKeyVerifier(opts)
	if err == nil {
		t.Error("Expected error for nonexistent public key, got nil")
	}
}

func TestNewKeyVerifier_ValidPaths(t *testing.T) {
	tmpDir := t.TempDir()

	// Create model directory
	modelDir := filepath.Join(tmpDir, "model")
	if err := os.MkdirAll(modelDir, 0755); err != nil {
		t.Fatalf("Failed to create model directory: %v", err)
	}

	// Create signature file
	sigFile := filepath.Join(tmpDir, "sig.json")
	if err := os.WriteFile(sigFile, []byte("{}"), 0644); err != nil {
		t.Fatalf("Failed to create signature file: %v", err)
	}

	// Create dummy public key file
	keyFile := filepath.Join(tmpDir, "key.pub")
	if err := os.WriteFile(keyFile, []byte("dummy"), 0644); err != nil {
		t.Fatalf("Failed to create key file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:      modelDir,
		SignaturePath:  sigFile,
		IgnorePaths:    []string{},
		IgnoreGitPaths: false,
		AllowSymlinks:  false,
		PublicKeyPath:  keyFile,
	}

	verifier, err := NewKeyVerifier(opts)
	if err != nil {
		t.Fatalf("Expected no error for valid paths, got: %v", err)
	}

	if verifier == nil {
		t.Fatal("Expected non-nil verifier")
	}
}

func TestNewKeyVerifier_WithIgnorePaths(t *testing.T) {
	tmpDir := t.TempDir()

	// Create model directory
	modelDir := filepath.Join(tmpDir, "model")
	if err := os.MkdirAll(modelDir, 0755); err != nil {
		t.Fatalf("Failed to create model directory: %v", err)
	}

	// Create ignore path directory
	ignoreDir := filepath.Join(modelDir, "ignored")
	if err := os.MkdirAll(ignoreDir, 0755); err != nil {
		t.Fatalf("Failed to create ignore directory: %v", err)
	}

	// Create signature file
	sigFile := filepath.Join(tmpDir, "sig.json")
	if err := os.WriteFile(sigFile, []byte("{}"), 0644); err != nil {
		t.Fatalf("Failed to create signature file: %v", err)
	}

	// Create dummy public key file
	keyFile := filepath.Join(tmpDir, "key.pub")
	if err := os.WriteFile(keyFile, []byte("dummy"), 0644); err != nil {
		t.Fatalf("Failed to create key file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:      modelDir,
		SignaturePath:  sigFile,
		IgnorePaths:    []string{"ignored"},
		IgnoreGitPaths: true,
		AllowSymlinks:  false,
		PublicKeyPath:  keyFile,
	}

	verifier, err := NewKeyVerifier(opts)
	if err != nil {
		t.Fatalf("Expected no error with valid ignore paths, got: %v", err)
	}

	if verifier == nil {
		t.Fatal("Expected non-nil verifier")
	}
}

func TestNewKeyVerifier_InvalidIgnorePath(t *testing.T) {
	tmpDir := t.TempDir()

	// Create model directory
	modelDir := filepath.Join(tmpDir, "model")
	if err := os.MkdirAll(modelDir, 0755); err != nil {
		t.Fatalf("Failed to create model directory: %v", err)
	}

	// Create signature file
	sigFile := filepath.Join(tmpDir, "sig.json")
	if err := os.WriteFile(sigFile, []byte("{}"), 0644); err != nil {
		t.Fatalf("Failed to create signature file: %v", err)
	}

	// Create dummy public key file
	keyFile := filepath.Join(tmpDir, "key.pub")
	if err := os.WriteFile(keyFile, []byte("dummy"), 0644); err != nil {
		t.Fatalf("Failed to create key file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:     modelDir,
		SignaturePath: sigFile,
		IgnorePaths:   []string{"nonexistent/path"},
		PublicKeyPath: keyFile,
	}

	_, err := NewKeyVerifier(opts)
	if err == nil {
		t.Error("Expected error for nonexistent ignore path, got nil")
	}
}

func TestNewKeyVerifier_EmptyIgnorePaths(t *testing.T) {
	tmpDir := t.TempDir()

	// Create model directory
	modelDir := filepath.Join(tmpDir, "model")
	if err := os.MkdirAll(modelDir, 0755); err != nil {
		t.Fatalf("Failed to create model directory: %v", err)
	}

	// Create signature file
	sigFile := filepath.Join(tmpDir, "sig.json")
	if err := os.WriteFile(sigFile, []byte("{}"), 0644); err != nil {
		t.Fatalf("Failed to create signature file: %v", err)
	}

	// Create dummy public key file
	keyFile := filepath.Join(tmpDir, "key.pub")
	if err := os.WriteFile(keyFile, []byte("dummy"), 0644); err != nil {
		t.Fatalf("Failed to create key file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:     modelDir,
		SignaturePath: sigFile,
		IgnorePaths:   []string{},
		PublicKeyPath: keyFile,
	}

	verifier, err := NewKeyVerifier(opts)
	if err != nil {
		t.Fatalf("Expected no error with empty ignore paths, got: %v", err)
	}

	if verifier == nil {
		t.Fatal("Expected non-nil verifier")
	}
}

func TestNewKeyVerifier_AllOptions(t *testing.T) {
	tmpDir := t.TempDir()

	// Create model directory
	modelDir := filepath.Join(tmpDir, "model")
	if err := os.MkdirAll(modelDir, 0755); err != nil {
		t.Fatalf("Failed to create model directory: %v", err)
	}

	// Create signature file
	sigFile := filepath.Join(tmpDir, "sig.json")
	if err := os.WriteFile(sigFile, []byte("{}"), 0644); err != nil {
		t.Fatalf("Failed to create signature file: %v", err)
	}

	// Create dummy public key file
	keyFile := filepath.Join(tmpDir, "key.pub")
	if err := os.WriteFile(keyFile, []byte("dummy"), 0644); err != nil {
		t.Fatalf("Failed to create key file: %v", err)
	}

	opts := KeyVerifierOptions{
		ModelPath:           modelDir,
		SignaturePath:       sigFile,
		IgnorePaths:         []string{},
		IgnoreGitPaths:      true,
		AllowSymlinks:       true,
		IgnoreUnsignedFiles: true,
		PublicKeyPath:       keyFile,
	}

	verifier, err := NewKeyVerifier(opts)
	if err != nil {
		t.Fatalf("Expected no error with all options, got: %v", err)
	}

	if verifier == nil {
		t.Fatal("Expected non-nil verifier")
	}

	// Verify options are stored
	if !verifier.opts.IgnoreGitPaths {
		t.Error("IgnoreGitPaths not set correctly")
	}
	if !verifier.opts.AllowSymlinks {
		t.Error("AllowSymlinks not set correctly")
	}
	if !verifier.opts.IgnoreUnsignedFiles {
		t.Error("IgnoreUnsignedFiles not set correctly")
	}
}

// createKeyHintTestModel creates a small model directory for hint tests.
func createKeyHintTestModel(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "weights.bin"), []byte("model-weights-data"), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeKeyPairFiles generates an EC P-256 keypair, writing the private key
// (SEC1 "EC PRIVATE KEY" PEM, for signing) and the public key (PKIX "PUBLIC
// KEY" PEM, for verification). Returns both file paths.
func writeKeyPairFiles(t *testing.T, dir, name string) (privatePath, publicPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate EC key: %v", err)
	}

	privatePath = filepath.Join(dir, name+".pem")
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal EC private key: %v", err)
	}
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	publicPath = filepath.Join(dir, name+".pub")
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal public key: %v", err)
	}
	if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0644); err != nil {
		t.Fatal(err)
	}

	return privatePath, publicPath
}

// signModelWithKey signs the model at modelPath with the private key at
// keyPath, writing the bundle to sigPath.
func signModelWithKey(t *testing.T, modelPath, sigPath, keyPath string) {
	t.Helper()
	signer, err := signkey.NewKeySigner(signkey.KeySignerOptions{
		ModelPath:      modelPath,
		SignaturePath:  sigPath,
		PrivateKeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("failed to create key signer: %v", err)
	}
	if _, err := signer.Sign(context.Background()); err != nil {
		t.Fatalf("failed to sign model: %v", err)
	}
}

// blankBundleHint rewrites the bundle at sigPath with an empty public key
// hint, simulating a legacy bundle that carries no key identifier.
func blankBundleHint(t *testing.T, sigPath string) {
	t.Helper()
	data, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	vm, ok := raw["verificationMaterial"].(map[string]interface{})
	if !ok {
		t.Fatal("bundle has no verificationMaterial")
	}
	pk, ok := vm["publicKey"].(map[string]interface{})
	if !ok {
		t.Fatal("bundle has no publicKey")
	}
	pk["hint"] = ""
	out, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, out, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestKeyVerifier_WrongKeyFailsFastWithKeyMismatch verifies that verifying a
// bundle with a public key whose fingerprint does not match the bundle's key
// hint fails with an explicit key-mismatch error, not a generic signature
// failure.
func TestKeyVerifier_WrongKeyFailsFastWithKeyMismatch(t *testing.T) {
	// Given a model signed with key A and a different key B for verification
	tmpDir := t.TempDir()
	modelPath := createKeyHintTestModel(t)
	sigPath := filepath.Join(tmpDir, "sig.json")
	signKeyPath, _ := writeKeyPairFiles(t, tmpDir, "signing")
	_, otherPubPath := writeKeyPairFiles(t, tmpDir, "other")
	signModelWithKey(t, modelPath, sigPath, signKeyPath)

	// When verifying with the wrong public key
	verifier, err := NewKeyVerifier(KeyVerifierOptions{
		ModelPath:     modelPath,
		SignaturePath: sigPath,
		PublicKeyPath: otherPubPath,
	})
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}
	result, err := verifier.Verify(context.Background())

	// Then verification fails with an explicit key mismatch error
	if err == nil {
		t.Fatal("expected key mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "signed with a different key") {
		t.Errorf("expected explicit key mismatch error, got: %v", err)
	}
	if result.Verified {
		t.Error("expected result to not be verified")
	}
	if !strings.Contains(result.Message, "Key mismatch") {
		t.Errorf("expected key mismatch message, got: %q", result.Message)
	}
}

// TestKeyVerifier_MatchingHintSucceeds verifies that the hint pre-check does
// not affect verification with the correct public key.
func TestKeyVerifier_MatchingHintSucceeds(t *testing.T) {
	// Given a model signed and verified with the same key
	tmpDir := t.TempDir()
	modelPath := createKeyHintTestModel(t)
	sigPath := filepath.Join(tmpDir, "sig.json")
	keyPath, pubPath := writeKeyPairFiles(t, tmpDir, "signing")
	signModelWithKey(t, modelPath, sigPath, keyPath)

	// When verifying with the correct public key
	verifier, err := NewKeyVerifier(KeyVerifierOptions{
		ModelPath:     modelPath,
		SignaturePath: sigPath,
		PublicKeyPath: pubPath,
	})
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}
	result, err := verifier.Verify(context.Background())

	// Then verification succeeds
	if err != nil {
		t.Fatalf("expected verification to succeed, got: %v", err)
	}
	if !result.Verified {
		t.Errorf("expected verified result, got: %q", result.Message)
	}
}

// TestKeyVerifier_MissingHintWarnsAndVerifies verifies that a legacy bundle
// without a key hint logs a warning and still verifies normally.
func TestKeyVerifier_MissingHintWarnsAndVerifies(t *testing.T) {
	// Given a signed bundle whose key hint has been stripped
	tmpDir := t.TempDir()
	modelPath := createKeyHintTestModel(t)
	sigPath := filepath.Join(tmpDir, "sig.json")
	keyPath, pubPath := writeKeyPairFiles(t, tmpDir, "signing")
	signModelWithKey(t, modelPath, sigPath, keyPath)
	blankBundleHint(t, sigPath)

	// When verifying with the correct public key
	verifier, err := NewKeyVerifier(KeyVerifierOptions{
		ModelPath:     modelPath,
		SignaturePath: sigPath,
		PublicKeyPath: pubPath,
	})
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}
	result, err := verifier.Verify(context.Background())

	// Then verification still succeeds (warning only, no hard failure)
	if err != nil {
		t.Fatalf("expected verification to succeed without hint, got: %v", err)
	}
	if !result.Verified {
		t.Errorf("expected verified result, got: %q", result.Message)
	}
}

// v02BytesRepr replicates the bytes-repr escaping used by v0.2 signatures
// when the payload bytes were interpolated into the PAE string.
func v02BytesRepr(data []byte) string {
	var buf bytes.Buffer
	buf.WriteString("b'")
	for _, b := range data {
		switch b {
		case '\\':
			buf.WriteString(`\\`)
		case '\'':
			buf.WriteString(`\'`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if b < 0x20 || b > 0x7e {
				fmt.Fprintf(&buf, `\x%02x`, b)
			} else {
				buf.WriteByte(b)
			}
		}
	}
	buf.WriteByte('\'')
	return buf.String()
}

// rewriteSignatureToV02 re-signs the bundle's DSSE envelope with the v0.2
// buggy PAE encoding and a hardcoded SHA256, simulating a signature
// produced by model-signing v0.2.0.
func rewriteSignatureToV02(t *testing.T, sigPath, keyPath string) {
	t.Helper()

	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyData)
	if block == nil {
		t.Fatal("failed to decode private key PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	env, ok := raw["dsseEnvelope"].(map[string]interface{})
	if !ok {
		t.Fatal("bundle has no dsseEnvelope")
	}
	payloadType, ok := env["payloadType"].(string)
	if !ok {
		t.Fatal("envelope has no payloadType")
	}
	payloadB64, ok := env["payload"].(string)
	if !ok {
		t.Fatal("envelope has no payload")
	}
	payload, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		t.Fatal(err)
	}

	// v0.2 PAE: "DSSEV1 LEN(pt) pt LEN(payload) b'...'"
	pae := fmt.Sprintf("DSSEV1 %d %s %d %s",
		len(payloadType), payloadType, len(payload), v02BytesRepr(payload))
	digest := sha256.Sum256([]byte(pae))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	sigs, ok := env["signatures"].([]interface{})
	if !ok || len(sigs) == 0 {
		t.Fatal("envelope has no signatures")
	}
	sigs[0].(map[string]interface{})["sig"] = base64.StdEncoding.EncodeToString(sig)

	out, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, out, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestKeyVerifier_V02SignatureVerifies verifies that a key-signed bundle
// using the v0.2 buggy PAE encoding verifies through the compatibility
// fallback on the key path, while current signatures keep verifying.
func TestKeyVerifier_V02SignatureVerifies(t *testing.T) {
	// Given a model signed with a key and rewritten to the v0.2 encoding
	tmpDir := t.TempDir()
	modelPath := createKeyHintTestModel(t)
	sigPath := filepath.Join(tmpDir, "model.sig")
	privPath, pubPath := writeKeyPairFiles(t, tmpDir, "signing")
	signModelWithKey(t, modelPath, sigPath, privPath)
	rewriteSignatureToV02(t, sigPath, privPath)

	// When verifying with the key verifier
	verifier, err := NewKeyVerifier(KeyVerifierOptions{
		ModelPath:     modelPath,
		SignaturePath: sigPath,
		PublicKeyPath: pubPath,
	})
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}
	result, err := verifier.Verify(context.Background())

	// Then verification succeeds via the compatibility fallback
	if err != nil {
		t.Fatalf("expected v0.2 signature to verify, got: %v", err)
	}
	if !result.Verified {
		t.Errorf("expected verified result, got: %+v", result)
	}
}

// TestKeyVerifier_CurrentSignatureStillVerifies verifies that current
// signatures still verify on the key path with the fallback in place.
func TestKeyVerifier_CurrentSignatureStillVerifies(t *testing.T) {
	// Given a model signed with a key in the current format
	tmpDir := t.TempDir()
	modelPath := createKeyHintTestModel(t)
	sigPath := filepath.Join(tmpDir, "model.sig")
	privPath, pubPath := writeKeyPairFiles(t, tmpDir, "signing")
	signModelWithKey(t, modelPath, sigPath, privPath)

	// When verifying with the key verifier
	verifier, err := NewKeyVerifier(KeyVerifierOptions{
		ModelPath:     modelPath,
		SignaturePath: sigPath,
		PublicKeyPath: pubPath,
	})
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}
	result, err := verifier.Verify(context.Background())

	// Then verification succeeds through the primary path
	if err != nil {
		t.Fatalf("expected current signature to verify, got: %v", err)
	}
	if !result.Verified {
		t.Errorf("expected verified result, got: %+v", result)
	}
}

// tamperBundlePayload rewrites the bundle's DSSE payload, leaving the
// signature and key hint intact, so signature verification fails while the
// key-hint pre-check still passes.
func tamperBundlePayload(t *testing.T, sigPath string) {
	t.Helper()
	data, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	env, ok := raw["dsseEnvelope"].(map[string]interface{})
	if !ok {
		t.Fatal("bundle has no dsseEnvelope")
	}
	payloadB64, ok := env["payload"].(string)
	if !ok {
		t.Fatal("envelope has no payload")
	}
	payload, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		t.Fatal(err)
	}
	env["payload"] = base64.StdEncoding.EncodeToString(append(payload, ' '))

	out, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, out, 0600); err != nil {
		t.Fatal(err)
	}
}

// TestKeyVerifier_TamperedCurrentSignatureStillRejected verifies that the
// v0.2 fallback does not rescue a current signature whose content was
// tampered with: the key hint still matches, so verification reaches the
// fallback, which must also reject it.
func TestKeyVerifier_TamperedCurrentSignatureStillRejected(t *testing.T) {
	// Given a current signature whose payload was altered after signing
	tmpDir := t.TempDir()
	modelPath := createKeyHintTestModel(t)
	sigPath := filepath.Join(tmpDir, "model.sig")
	privPath, pubPath := writeKeyPairFiles(t, tmpDir, "signing")
	signModelWithKey(t, modelPath, sigPath, privPath)
	tamperBundlePayload(t, sigPath)

	// When verifying with the matching public key
	verifier, err := NewKeyVerifier(KeyVerifierOptions{
		ModelPath:     modelPath,
		SignaturePath: sigPath,
		PublicKeyPath: pubPath,
	})
	if err != nil {
		t.Fatalf("failed to create verifier: %v", err)
	}
	result, err := verifier.Verify(context.Background())

	// Then verification still fails: the fallback must not rescue it
	if err == nil {
		t.Fatal("expected tampered signature to be rejected, got nil error")
	}
	if result.Verified {
		t.Error("expected result to not be verified")
	}
}
