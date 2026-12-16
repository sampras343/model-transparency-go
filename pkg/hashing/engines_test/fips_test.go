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

package engines_test

import (
	"crypto/fips140"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	hashengines "github.com/sigstore/model-signing/pkg/hashing/engines"
	"github.com/sigstore/model-signing/pkg/internal/testutil"
)

func TestBLAKE2RegistrationFIPSModes(t *testing.T) {
	const modeEnv = "MODEL_SIGNING_TEST_FIPS_REGISTRY_MODE"
	if mode := os.Getenv(modeEnv); mode != "" {
		wantEnabled := mode != "off"
		if fips140.Enabled() != wantEnabled {
			t.Fatalf("FIPS enabled = %t, want %t for %s", fips140.Enabled(), wantEnabled, mode)
		}
		if hashengines.IsSupported("blake2b") == wantEnabled {
			t.Fatalf("BLAKE2b support = %t, want %t", hashengines.IsSupported("blake2b"), !wantEnabled)
		}
		if slices.Contains(hashengines.SupportedAlgorithms(), "blake2b") == wantEnabled {
			t.Fatalf("BLAKE2b algorithm listing does not match FIPS mode %s", mode)
		}
		engine, err := hashengines.Create("blake2b")
		if wantEnabled {
			if err == nil || engine != nil {
				t.Fatalf("Create(blake2b) = (%v, %v), want unsupported algorithm", engine, err)
			}
			if !errors.Is(err, hashengines.ErrDisabledInFIPSMode) ||
				!strings.Contains(err.Error(), "unsupported hash algorithm: blake2b") {
				t.Fatalf("Create(blake2b) error = %v, want unsupported algorithm disabled in FIPS mode", err)
			}
		} else if err != nil || engine == nil {
			t.Fatalf("Create(blake2b) = (%v, %v), want an engine", engine, err)
		}
		if _, err := hashengines.Create("md5"); err == nil || errors.Is(err, hashengines.ErrDisabledInFIPSMode) {
			t.Fatalf("Create(md5) error = %v, want an ordinary unsupported algorithm error", err)
		}
		return
	}

	for _, mode := range []string{"off", "on", "only"} {
		t.Run(mode, func(t *testing.T) {
			testutil.RunTestInSubprocess(t, "TestBLAKE2RegistrationFIPSModes", mode, modeEnv+"="+mode)
		})
	}
}
