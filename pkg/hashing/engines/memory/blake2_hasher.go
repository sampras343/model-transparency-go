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

package memory

import (
	"crypto/fips140"
	"hash"

	hashengines "github.com/sigstore/model-signing/pkg/hashing/engines"
	"golang.org/x/crypto/blake2b"
)

func init() {
	// BLAKE2b is not a FIPS-approved algorithm, so it is not offered through
	// the hash engine registry when native Go FIPS 140-3 mode is enabled.
	if fips140.Enabled() {
		return
	}

	// Register BLAKE2b hash engine
	hashengines.MustRegister("blake2b", func() (hashengines.StreamingHashEngine, error) {
		return NewBLAKE2(nil)
	})
}

// BLAKE2 is a type alias for GenericHashEngine configured for BLAKE2b-512 hashing.
//
// This type maintains backward compatibility while using the generic implementation
// to eliminate code duplication. BLAKE2b-512 produces 512-bit (64-byte) digests.
//
// FIPS 140-3 restrictions apply only to registry-based selection (see
// hashengines.Create); this type and NewBLAKE2 do not check FIPS mode.
type BLAKE2 = GenericHashEngine

// NewBLAKE2 creates a new BLAKE2b-512 hash engine.
//
// The initialData parameter contains optional initial bytes to hash immediately.
// If initialData is non-nil and non-empty, it is written to the hash state.
//
// NewBLAKE2 does not enforce native Go FIPS 140-3 mode. When FIPS mode is
// enabled, "blake2b" is not registered and hashengines.Create rejects it, but
// callers that construct this engine directly remain responsible for their
// own algorithm policy.
//
// Returns a configured BLAKE2 engine ready to compute BLAKE2b-512 digests.
func NewBLAKE2(initialData []byte) (*BLAKE2, error) {
	return NewGenericHashEngine(
		"blake2b",
		blake2b.Size,
		func() (hash.Hash, error) {
			return blake2b.New512(nil) // 512-bit BLAKE2b digest with no key
		},
		initialData,
	)
}
