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

package signing

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sigstore/model-signing/pkg/logging"
	"github.com/sigstore/model-signing/pkg/modelartifact"
)

func createTestModel(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "weights.bin"), []byte("model weights"), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPreparePayload_ForwardsHashAlgorithm(t *testing.T) {
	modelDir := createTestModel(t)
	sigPath := filepath.Join(modelDir, "model.sig")

	m, payload, err := PreparePayload(modelDir, sigPath, modelartifact.Options{
		HashAlgorithm: "blake2b",
	}, logging.EnsureLogger(nil))
	if err != nil {
		t.Fatalf("PreparePayload failed: %v", err)
	}
	if m == nil || payload == nil {
		t.Fatal("expected non-nil manifest and payload")
	}

	for _, rd := range m.ResourceDescriptors() {
		if rd.Digest.Algorithm() != "blake2b" {
			t.Errorf("expected blake2b digest, got %s", rd.Digest.Algorithm())
		}
	}
}

func TestPreparePayload_ForwardsShardSize(t *testing.T) {
	modelDir := createTestModel(t)
	sigPath := filepath.Join(modelDir, "model.sig")

	m, payload, err := PreparePayload(modelDir, sigPath, modelartifact.Options{
		ShardSize: 4,
	}, logging.EnsureLogger(nil))
	if err != nil {
		t.Fatalf("PreparePayload failed: %v", err)
	}
	if m == nil || payload == nil {
		t.Fatal("expected non-nil manifest and payload")
	}

	// "model weights" is 13 bytes; with ShardSize=4 we expect 4 shards (4+4+4+1)
	descs := m.ResourceDescriptors()
	if len(descs) < 2 {
		t.Errorf("expected multiple shards with ShardSize=4, got %d descriptors", len(descs))
	}
}

func TestPreparePayload_ExcludesSignaturePath(t *testing.T) {
	modelDir := createTestModel(t)
	sigPath := filepath.Join(modelDir, "model.sig")

	// Create the signature file so it would be hashed if not excluded
	if err := os.WriteFile(sigPath, []byte("sig"), 0644); err != nil {
		t.Fatal(err)
	}

	m, _, err := PreparePayload(modelDir, sigPath, modelartifact.Options{}, logging.EnsureLogger(nil))
	if err != nil {
		t.Fatalf("PreparePayload failed: %v", err)
	}

	for _, rd := range m.ResourceDescriptors() {
		if rd.Identifier == "model.sig" {
			t.Error("signature file should be excluded from manifest")
		}
	}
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

// TestPreparePayloadWarnsDeprecatedAllowSymlinks verifies that preparing a
// signing payload with allow_symlinks enabled emits a deprecation warning
// naming the future removal.
func TestPreparePayloadWarnsDeprecatedAllowSymlinks(t *testing.T) {
	// Given a model containing a symlink allowed during signing
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real.txt"), []byte("data"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Skip("symlinks not supported on this platform")
	}

	// When preparing the signing payload with symlinks allowed
	logger := &capturingWarnLogger{}
	_, _, err := PreparePayload(dir, filepath.Join(dir, "model.sig"), modelartifact.Options{AllowSymlinks: true}, logger)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Then a deprecation warning was emitted
	found := false
	for _, w := range logger.Warnings() {
		if strings.Contains(w, "allow_symlinks") && strings.Contains(w, "deprecated") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected an allow_symlinks deprecation warning, got %v", logger.Warnings())
	}
}

// TestPreparePayloadNoWarningWithoutAllowSymlinks verifies that no
// deprecation warning is emitted when symlinks are not allowed.
func TestPreparePayloadNoWarningWithoutAllowSymlinks(t *testing.T) {
	dir := createTestModel(t)

	logger := &capturingWarnLogger{}
	_, _, err := PreparePayload(dir, filepath.Join(dir, "model.sig"), modelartifact.Options{}, logger)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if warnings := logger.Warnings(); len(warnings) != 0 {
		t.Errorf("expected no warnings, got %v", warnings)
	}
}
