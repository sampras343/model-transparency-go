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

package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/model-signing/pkg/logging"
	"github.com/sigstore/model-signing/pkg/modelartifact"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	sigbundle "github.com/sigstore/sigstore-go/pkg/bundle"
)

func createTestModel(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "weights.bin"), []byte("model-weights-data"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "params.json"), []byte(`{"layers": 12}`), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func signAndMarshal(t *testing.T, modelPath string, opts modelartifact.Options) []byte {
	t.Helper()
	m, err := modelartifact.Canonicalize(modelPath, opts)
	if err != nil {
		t.Fatalf("failed to canonicalize: %v", err)
	}
	payload, err := modelartifact.MarshalPayload(m)
	if err != nil {
		t.Fatalf("failed to marshal payload: %v", err)
	}
	return payload
}

func TestCompareModelWithBundle_SHA256RoundTrip(t *testing.T) {
	modelPath := createTestModel(t)
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
	})

	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err != nil {
		t.Fatalf("sha256 round-trip failed: %v", err)
	}
}

func TestCompareModelWithBundle_Blake2bRoundTrip(t *testing.T) {
	modelPath := createTestModel(t)

	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "blake2b",
	})

	// Verify with default opts (would use sha256 if bug is present)
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err != nil {
		t.Fatalf("blake2b round-trip failed (verifier should use bundle's hash_type): %v", err)
	}
}

func TestCompareModelWithBundle_ShardRoundTrip(t *testing.T) {
	modelPath := createTestModel(t)

	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
		ShardSize:     16,
	})

	// Verify with default opts (would use file serialization if bug is present)
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err != nil {
		t.Fatalf("shard round-trip failed (verifier should use bundle's shard_size): %v", err)
	}
}

func TestCompareModelWithBundle_Blake2bShardRoundTrip(t *testing.T) {
	modelPath := createTestModel(t)

	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "blake2b",
		ShardSize:     32,
	})

	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err != nil {
		t.Fatalf("blake2b+shard round-trip failed: %v", err)
	}
}

func TestCompareModelWithBundle_ShardMethodMissingSizeRejects(t *testing.T) {
	modelPath := createTestModel(t)

	// Sign with shards to get a valid shard payload
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
		ShardSize:     16,
	})

	// Tamper: remove shard_size from serialization params so method
	// says "shards" but shard_size is absent (spec §8.4 step 1).
	var raw map[string]interface{}
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatal(err)
	}
	predicate := raw["predicate"].(map[string]interface{})
	serialization := predicate["serialization"].(map[string]interface{})
	delete(serialization, "shard_size")
	tampered, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}

	err = CompareModelWithBundle(tampered, modelPath, modelartifact.Options{}, false)
	if err == nil {
		t.Fatal("expected error for shard method without shard_size")
	}
}

func TestCompareModelWithBundle_MismatchDetected(t *testing.T) {
	modelPath := createTestModel(t)

	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
	})

	// Tamper with a file
	if err := os.WriteFile(filepath.Join(modelPath, "weights.bin"), []byte("tampered"), 0644); err != nil {
		t.Fatal(err)
	}

	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err == nil {
		t.Fatal("expected mismatch error after tampering")
	}
	if !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected mismatch in error, got: %v", err)
	}
}

func TestCompareModelWithBundle_IgnorePathsFromCaller(t *testing.T) {
	modelPath := createTestModel(t)

	// Sign without ignoring anything
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
	})

	// Add a new file that wasn't signed
	if err := os.WriteFile(filepath.Join(modelPath, "signature.sig"), []byte("sig"), 0644); err != nil {
		t.Fatal(err)
	}

	// Without ignore: should detect extra file
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err == nil {
		t.Fatal("expected error for extra unsigned file")
	}

	// With ignore of the signature file (relative to model root per spec §6.2.1)
	err = CompareModelWithBundle(payload, modelPath, modelartifact.Options{
		IgnorePaths: []string{"signature.sig"},
	}, false)
	if err != nil {
		t.Fatalf("should pass when ignoring the extra file: %v", err)
	}
}

func TestCompareModelWithBundle_BundleIgnorePathsHonored(t *testing.T) {
	modelPath := createTestModel(t)

	// Add a file that will be ignored during signing
	if err := os.WriteFile(filepath.Join(modelPath, "extra.dat"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}

	// Sign WITH ignore_paths (bundle records ignore_paths=["extra.dat"])
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
		IgnorePaths:   []string{"extra.dat"},
	})

	// Verify without passing IgnorePaths in opts — the bundle's
	// ignore_paths=["extra.dat"] is extracted and used (spec §8.4).
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err != nil {
		t.Fatalf("should pass: bundle's ignore_paths should be honored: %v", err)
	}
}

func TestCompareModelWithBundle_IgnorePathsMerged(t *testing.T) {
	modelPath := createTestModel(t)

	// Sign with bundle ignoring one file
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
		IgnorePaths:   []string{"bundle-ignored.dat"},
	})

	// Add two extra files after signing
	if err := os.WriteFile(filepath.Join(modelPath, "bundle-ignored.dat"), []byte("b"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modelPath, "caller-ignored.dat"), []byte("c"), 0644); err != nil {
		t.Fatal(err)
	}

	// Verify with caller ignoring the other file — both should be excluded
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{
		IgnorePaths: []string{"caller-ignored.dat"},
	}, false)
	if err != nil {
		t.Fatalf("should pass with merged ignore paths: %v", err)
	}
}

func TestCompareModelWithBundle_BundleIgnoreGitPathsDerived(t *testing.T) {
	modelPath := createTestModel(t)

	// Add a git-related file
	if err := os.WriteFile(filepath.Join(modelPath, ".gitignore"), []byte("*.log"), 0644); err != nil {
		t.Fatal(err)
	}

	// Sign WITHOUT ignoring git paths — .gitignore is included in manifest
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm:  "sha256",
		IgnoreGitPaths: false,
	})

	// Verify with IgnoreGitPaths: true (CLI default) — should still pass
	// because the bundle's ignore_paths does not contain git paths, so
	// CompareModelWithBundle sets IgnoreGitPaths=false (spec §8.4 step 6).
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{
		IgnoreGitPaths: true,
	}, false)
	if err != nil {
		t.Fatalf("should pass: verifier should derive git-path exclusion from bundle: %v", err)
	}
}

func TestCompareModelWithBundle_SymlinkAddedAfterSigning(t *testing.T) {
	modelPath := createTestModel(t)

	// Sign without allow_symlinks (bundle records allow_symlinks=false)
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
	})

	// Add a symlink after signing
	if err := os.Symlink(
		filepath.Join(modelPath, "weights.bin"),
		filepath.Join(modelPath, "link.bin"),
	); err != nil {
		t.Skip("symlinks not supported on this platform")
	}

	// Bundle's allow_symlinks=false is used regardless of caller opts.
	// Symlink should be rejected even with ignoreUnsigned.
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, true)
	if err == nil {
		t.Fatal("expected error: bundle's allow_symlinks=false should reject symlinks")
	}
}

func TestCompareModelWithBundle_BundleAllowSymlinksHonored(t *testing.T) {
	modelPath := createTestModel(t)

	// Create a symlink before signing
	if err := os.Symlink(
		filepath.Join(modelPath, "weights.bin"),
		filepath.Join(modelPath, "link.bin"),
	); err != nil {
		t.Skip("symlinks not supported on this platform")
	}

	// Sign WITH allow_symlinks (bundle records allow_symlinks=true)
	payload := signAndMarshal(t, modelPath, modelartifact.Options{
		HashAlgorithm: "sha256",
		AllowSymlinks: true,
	})

	// Verify without passing AllowSymlinks in opts — the bundle's
	// allow_symlinks=true is extracted and used (spec §8.4).
	err := CompareModelWithBundle(payload, modelPath, modelartifact.Options{}, false)
	if err != nil {
		t.Fatalf("should pass: bundle's allow_symlinks=true should be honored: %v", err)
	}
}

// buildTestTimestampResponse creates a valid RFC 3161 timestamp response for testing.
func buildTestTimestampResponse(t *testing.T, genTime time.Time) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test TSA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	ts := &timestamp.Timestamp{
		HashAlgorithm:     crypto.SHA256,
		HashedMessage:     make([]byte, 32), // zero: only testing timestamp parsing, not hash binding
		Time:              genTime,
		Policy:            asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
		Nonce:             big.NewInt(42),
		AddTSACertificate: true,
	}

	respBytes, err := ts.CreateResponseWithOpts(cert, key, crypto.SHA256)
	if err != nil {
		t.Fatalf("create timestamp response: %v", err)
	}

	return respBytes
}

func bundleWithTimestamp(t *testing.T, tsBytes []byte) *sigbundle.Bundle {
	t.Helper()
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{
					{SignedTimestamp: tsBytes},
				},
			},
		},
	}
	bndl := &sigbundle.Bundle{Bundle: pb}
	return bndl
}

func TestGetTimestampFromBundle_Valid(t *testing.T) {
	expectedTime := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	tsResp := buildTestTimestampResponse(t, expectedTime)
	bndl := bundleWithTimestamp(t, tsResp)

	got, ok := GetTimestampFromBundle(bndl)
	if !ok {
		t.Fatal("expected ok=true for valid timestamp")
	}
	if !got.Equal(expectedTime) {
		t.Errorf("timestamp: got %v, want %v", got, expectedTime)
	}
}

func TestGetTimestampFromBundle_NoTimestamp(t *testing.T) {
	pb := &protobundle.Bundle{
		MediaType:            "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{},
	}
	bndl := &sigbundle.Bundle{Bundle: pb}

	_, ok := GetTimestampFromBundle(bndl)
	if ok {
		t.Fatal("expected ok=false when no timestamp present")
	}
}

func TestGetTimestampFromBundle_InvalidBytes(t *testing.T) {
	bndl := bundleWithTimestamp(t, []byte{0xff, 0xfe, 0xfd})

	_, ok := GetTimestampFromBundle(bndl)
	if ok {
		t.Fatal("expected ok=false for invalid timestamp bytes")
	}
}

func TestGetTimestampFromBundle_NilVerificationMaterial(t *testing.T) {
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
	}
	bndl := &sigbundle.Bundle{Bundle: pb}

	_, ok := GetTimestampFromBundle(bndl)
	if ok {
		t.Fatal("expected ok=false for nil verification material")
	}
}

func TestGetTimestampFromBundle_EmptyTimestampList(t *testing.T) {
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{},
			},
		},
	}
	bndl := &sigbundle.Bundle{Bundle: pb}

	_, ok := GetTimestampFromBundle(bndl)
	if ok {
		t.Fatal("expected ok=false for empty timestamp list")
	}
}

func TestGetTimestampFromBundle_MultipleTimestamps_SelectsEarliest(t *testing.T) {
	earlierTime := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	laterTime := time.Date(2025, 7, 20, 8, 30, 0, 0, time.UTC)

	earlierResp := buildTestTimestampResponse(t, earlierTime)
	laterResp := buildTestTimestampResponse(t, laterTime)

	// Place the later timestamp first to verify earliest-wins, not first-wins.
	pb := &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			TimestampVerificationData: &protobundle.TimestampVerificationData{
				Rfc3161Timestamps: []*protocommon.RFC3161SignedTimestamp{
					{SignedTimestamp: laterResp},
					{SignedTimestamp: earlierResp},
				},
			},
		},
	}
	bndl := &sigbundle.Bundle{Bundle: pb}

	got, ok := GetTimestampFromBundle(bndl)
	if !ok {
		t.Fatal("expected ok=true for bundle with multiple timestamps")
	}
	if !got.Equal(earlierTime) {
		t.Errorf("expected earliest timestamp %v, got %v", earlierTime, got)
	}
}

func FuzzLoadBundleWithCompat(f *testing.F) {
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{}}`))
	f.Add([]byte(`{"verificationMaterial":{"publicKey":{"rawBytes":"dGVzdA==","keyDetails":"EC_SIGN_P256_SHA256"}}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = loadBundleWithCompat(data)
	})
}

func FuzzExtractCertChainFromJSON(f *testing.F) {
	f.Add([]byte(`{"verificationMaterial":{"x509CertificateChain":{"certificates":[{"rawBytes":"dGVzdA=="}]}}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = extractCertChainFromJSON(data)
	})
}

// capturingWarnLogger records warnings emitted through a logging.Logger.
type capturingWarnLogger struct {
	mu       sync.Mutex
	warnings []string
}

func (l *capturingWarnLogger) Debug(string, ...interface{})                     {}
func (l *capturingWarnLogger) Debugln(string)                                   {}
func (l *capturingWarnLogger) Info(string, ...interface{})                      {}
func (l *capturingWarnLogger) Infoln(string)                                    {}
func (l *capturingWarnLogger) Error(string, ...interface{})                     {}
func (l *capturingWarnLogger) Errorln(string)                                   {}
func (l *capturingWarnLogger) GetLevel() logging.LogLevel                       { return logging.LevelDebug }
func (l *capturingWarnLogger) Silent() bool                                     { return false }
func (l *capturingWarnLogger) WithField(string, interface{}) logging.Logger     { return l }
func (l *capturingWarnLogger) WithFields(map[string]interface{}) logging.Logger { return l }

func (l *capturingWarnLogger) Warn(format string, args ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warnings = append(l.warnings, fmt.Sprintf(format, args...))
}

func (l *capturingWarnLogger) Warnln(msg string) {
	l.Warn("%s", msg)
}

// Warnings returns the warnings captured so far.
func (l *capturingWarnLogger) Warnings() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.warnings...)
}

// TestCompareModelWithBundleSymlinkReplayNoWarning verifies that
// verification of a bundle recorded with allow_symlinks=true stays
// warning-free: the deprecation applies to the signing path only.
func TestCompareModelWithBundleSymlinkReplayNoWarning(t *testing.T) {
	// Given a signed payload produced with symlinks allowed
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real.txt"), []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Skip("symlinks not supported on this platform")
	}
	signed, err := modelartifact.Canonicalize(dir, modelartifact.Options{AllowSymlinks: true})
	if err != nil {
		t.Fatalf("unexpected error canonicalizing: %v", err)
	}
	payload, err := modelartifact.MarshalPayload(signed)
	if err != nil {
		t.Fatalf("unexpected error marshaling payload: %v", err)
	}

	// When verifying the payload against the model
	logger := &capturingWarnLogger{}
	if err := CompareModelWithBundle(payload, dir, modelartifact.Options{Logger: logger}, false); err != nil {
		t.Fatalf("unexpected error verifying: %v", err)
	}

	// Then no deprecation warning was emitted during verification
	if warnings := logger.Warnings(); len(warnings) != 0 {
		t.Errorf("expected no warnings during verification replay, got %v", warnings)
	}
}

// bundleWithDSSESignature builds a bundle whose DSSE envelope carries the
// given payload and signature.
func bundleWithDSSESignature(payloadType string, payload, sig []byte) *sigbundle.Bundle {
	return &sigbundle.Bundle{Bundle: &protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				PayloadType: payloadType,
				Payload:     payload,
				Signatures:  []*protodsse.Signature{{Sig: sig}},
			},
		},
	}}
}

// TestDSSEV02Compat_RejectsStandardEncoding verifies that the v0.2
// fallback does not accept a signature made with the current encoding.
// Callers reach it only after standard verification has already failed, so
// accepting the standard encoding there would re-admit bundles the standard
// verifier rejected for other reasons.
func TestDSSEV02Compat_RejectsStandardEncoding(t *testing.T) {
	// Given a signature over the current PAE encoding
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payloadType := "application/vnd.in-toto+json"
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	pae := dsse.PAE(payloadType, payload)
	digest := sha256.Sum256(pae)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	bndl := bundleWithDSSESignature(payloadType, payload, sig)

	// When checking it through the v0.2-only fallback
	compatErr := DSSEV02Compat(bndl, &key.PublicKey)

	// Then it is rejected, while the combined helper still accepts it
	if compatErr == nil {
		t.Error("expected the v0.2-only fallback to reject a standard-encoded signature")
	}
	if err := DSSEWithV02Compat(bndl, &key.PublicKey); err != nil {
		t.Errorf("expected the combined helper to accept a standard-encoded signature, got: %v", err)
	}
}

// TestDSSEV02Compat_AcceptsV02Encoding verifies that a signature made
// with the v0.2 buggy encoding is accepted by both the v0.2-only fallback
// and the combined helper.
func TestDSSEV02Compat_AcceptsV02Encoding(t *testing.T) {
	// Given a signature over the v0.2 buggy PAE encoding
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payloadType := "application/vnd.in-toto+json"
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	compatPAE := dssePAECompat(payloadType, payload)
	digest := sha256.Sum256(compatPAE)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	bndl := bundleWithDSSESignature(payloadType, payload, sig)

	// When checking it through both entry points
	// Then both accept the v0.2-encoded signature
	if err := DSSEV02Compat(bndl, &key.PublicKey); err != nil {
		t.Errorf("expected the v0.2 fallback to accept a v0.2-encoded signature, got: %v", err)
	}
	if err := DSSEWithV02Compat(bndl, &key.PublicKey); err != nil {
		t.Errorf("expected the combined helper to accept a v0.2-encoded signature, got: %v", err)
	}
}

// TestDSSEPAECompatMatchesReferenceVectors checks the v0.2 compatibility
// encoder byte-for-byte against vectors produced by the Python reference
// implementation, including the quoting rule for payloads that hold a
// single quote but no double quote.
func TestDSSEPAECompatMatchesReferenceVectors(t *testing.T) {
	const payloadType = "application/vnd.in-toto+json"
	tests := []struct {
		name       string
		payloadHex string
		wantHex    string
	}{
		{name: "plain JSON payload", payloadHex: "7b225f74797065223a2268747470733a2f2f696e2d746f746f2e696f2f53746174656d656e742f7631222c227375626a656374223a5b5d7d", wantHex: "445353455631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e2035362062277b225f74797065223a2268747470733a2f2f696e2d746f746f2e696f2f53746174656d656e742f7631222c227375626a656374223a5b5d7d27"},
		{name: "apostrophe inside JSON", payloadHex: "7b226e616d65223a22697427732e62696e227d", wantHex: "445353455631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e2031392062277b226e616d65223a2269745c27732e62696e227d27"},
		{name: "backslash", payloadHex: "7b2270223a22615c5c62227d", wantHex: "445353455631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e2031322062277b2270223a22615c5c5c5c62227d27"},
		{name: "newline", payloadHex: "7b2261223a317d0a", wantHex: "445353455631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e20382062277b2261223a317d5c6e27"},
		{name: "non-ASCII bytes", payloadHex: "7b226e223a22636166c3a9227d", wantHex: "445353455631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e2031332062277b226e223a226361665c7863335c786139227d27"},
		{name: "apostrophe without double quote", payloadHex: "69742773", wantHex: "445353455631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e20342062226974277322"},
		{name: "tab and carriage return", payloadHex: "7b2261223a09317d0d", wantHex: "445353455631203238206170706c69636174696f6e2f766e642e696e2d746f746f2b6a736f6e20392062277b2261223a5c74317d5c7227"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload, err := hex.DecodeString(tt.payloadHex)
			if err != nil {
				t.Fatal(err)
			}

			got := hex.EncodeToString(dssePAECompat(payloadType, payload))

			if got != tt.wantHex {
				t.Errorf("v0.2 PAE encoding differs from the reference:\n got %s\nwant %s", got, tt.wantHex)
			}
		})
	}
}
