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

// Package testutil provides helpers shared by tests in this module.
package testutil

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// RunTestInSubprocess runs the test or subtest called name in a new process
// of the current test binary, because native Go FIPS 140-3 mode is fixed at
// process startup. The child keeps every inherited GODEBUG setting except
// fips140, which is replaced by fipsMode. Each env entry has the form
// KEY=value and replaces every inherited value of KEY.
//
// The calling test fails unless the child runs name and it passes.
func RunTestInSubprocess(t *testing.T, name, fipsMode string, env ...string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	if output, err := runTest(t.Context(), executable, name, fipsMode, os.Environ(), env); err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
}

func runTest(ctx context.Context, executable, name, fipsMode string, environ, env []string) ([]byte, error) {
	childEnv, err := subprocessEnv(environ, fipsMode, env)
	if err != nil {
		return nil, err
	}
	//nolint:gosec // G204: re-executes the current test binary without a shell.
	cmd := exec.CommandContext(ctx, executable, "-test.run="+runPattern(name), "-test.v")
	cmd.Env = childEnv
	output, err := cmd.CombinedOutput()
	if err != nil {
		return output, fmt.Errorf("subprocess test %s with GODEBUG fips140=%s: %w", name, fipsMode, err)
	}
	// go test exits successfully when nothing matches or the test is skipped.
	if !bytes.Contains(output, []byte("--- PASS: "+name+" (")) {
		return output, fmt.Errorf("subprocess test %s with GODEBUG fips140=%s did not run and pass", name, fipsMode)
	}
	return output, nil
}

// runPattern returns a -test.run pattern matching exactly the test name.
// The testing package matches each slash-separated element separately.
func runPattern(name string) string {
	elems := strings.Split(name, "/")
	for i, elem := range elems {
		elems[i] = "^" + regexp.QuoteMeta(elem) + "$"
	}
	return strings.Join(elems, "/")
}

// subprocessEnv returns environ with GODEBUG's fips140 settings replaced by
// fipsMode and with the env overrides replacing inherited variables.
func subprocessEnv(environ []string, fipsMode string, env []string) ([]string, error) {
	overrides := make(map[string]bool, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "" {
			return nil, fmt.Errorf("environment override %q must have the form KEY=value", entry)
		}
		if key == "GODEBUG" {
			return nil, fmt.Errorf("environment override %q must not set GODEBUG; use fipsMode", entry)
		}
		if overrides[key] {
			return nil, fmt.Errorf("duplicate environment override for %s", key)
		}
		overrides[key] = true
	}

	var godebug []string
	foundGODEBUG := false
	result := make([]string, 0, len(environ)+len(env)+1)
	for _, entry := range environ {
		key, value, _ := strings.Cut(entry, "=")
		switch {
		case key == "GODEBUG":
			// Like the Go runtime, use the first GODEBUG entry.
			if !foundGODEBUG {
				foundGODEBUG = true
				for _, setting := range strings.Split(value, ",") {
					settingKey, _, _ := strings.Cut(setting, "=")
					if setting != "" && settingKey != "fips140" {
						godebug = append(godebug, setting)
					}
				}
			}
		case overrides[key]:
		default:
			result = append(result, entry)
		}
	}
	godebug = append(godebug, "fips140="+fipsMode)
	result = append(result, env...)
	return append(result, "GODEBUG="+strings.Join(godebug, ",")), nil
}
