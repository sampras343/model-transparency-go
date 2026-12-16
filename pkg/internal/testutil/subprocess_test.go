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

package testutil

import (
	"crypto/fips140"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const childModeEnv = "MODEL_SIGNING_TESTUTIL_CHILD_MODE"

func TestRunTestInSubprocess(t *testing.T) {
	t.Setenv("GODEBUG", "fips140=only,testutilkey=1")
	for _, mode := range []string{"off", "on", "only"} {
		t.Run(mode, func(t *testing.T) {
			RunTestInSubprocess(t, "TestSubprocessChild/a.b", mode, childModeEnv+"="+mode)
		})
	}
}

func TestRunTestFailures(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		testName string
		env      []string
		wantErr  string
	}{
		{"child fails", "TestSubprocessChild/axb", []string{childModeEnv + "=off"}, "exit status"},
		{"child skips", "TestSubprocessChild", nil, "did not run and pass"},
		{"no matching test", "TestDoesNotExist", nil, "did not run and pass"},
		{"invalid override", "TestSubprocessChild", []string{"GODEBUG=fips140=on"}, "must not set GODEBUG"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := runTest(t.Context(), executable, tt.testName, "off", os.Environ(), tt.env)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("runTest error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// TestSubprocessChild is run by TestRunTestInSubprocess and TestRunTestFailures.
func TestSubprocessChild(t *testing.T) {
	mode := os.Getenv(childModeEnv)
	if mode == "" {
		t.Skip("run as a subprocess by TestRunTestInSubprocess")
	}
	t.Run("a.b", func(t *testing.T) {
		if fips140.Enabled() != (mode != "off") {
			t.Fatalf("FIPS enabled = %t for mode %s", fips140.Enabled(), mode)
		}
		if got, want := os.Getenv("GODEBUG"), "testutilkey=1,fips140="+mode; got != want {
			t.Fatalf("GODEBUG = %q, want %q", got, want)
		}
	})
	// Fails if the escaped pattern for "a.b" also matches this sibling.
	t.Run("axb", func(t *testing.T) {
		t.Fatal("sibling subtest ran")
	})
}

func TestRunPattern(t *testing.T) {
	tests := []struct {
		name    string
		test    string
		want    string
		match   []string
		noMatch []string
	}{
		{"top level", "TestA", "^TestA$", []string{"TestA"}, []string{"TestAB", "XTestA"}},
		{"subtest", "TestA/sub", "^TestA$/^sub$", nil, nil},
		{"metacharacters", "TestA/a.b+c", `^TestA$/^a\.b\+c$`, []string{"a.b+c"}, []string{"axb+c", "a.bbc"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runPattern(tt.test)
			if got != tt.want {
				t.Fatalf("runPattern(%q) = %q, want %q", tt.test, got, tt.want)
			}
			elems := strings.Split(got, "/")
			re := regexp.MustCompile(elems[len(elems)-1])
			for _, s := range tt.match {
				if !re.MatchString(s) {
					t.Errorf("%q does not match %q", got, s)
				}
			}
			for _, s := range tt.noMatch {
				if re.MatchString(s) {
					t.Errorf("%q unexpectedly matches %q", got, s)
				}
			}
		})
	}
}

func TestSubprocessEnv(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		env     []string
		want    []string
		wantErr string
	}{
		{
			name:    "adds fips140 when GODEBUG is absent",
			environ: []string{"HOME=/home"},
			want:    []string{"HOME=/home", "GODEBUG=fips140=on"},
		},
		{
			name:    "replaces every fips140 setting and keeps others in order",
			environ: []string{"GODEBUG=fips140=only,a=1,,fips140=off,b=2", "HOME=/home"},
			want:    []string{"HOME=/home", "GODEBUG=a=1,b=2,fips140=on"},
		},
		{
			name:    "uses the first of duplicate GODEBUG entries",
			environ: []string{"GODEBUG=a=1", "GODEBUG=b=2"},
			want:    []string{"GODEBUG=a=1,fips140=on"},
		},
		{
			name:    "overrides replace every inherited value",
			environ: []string{"X=old", "HOME=/home", "X=older"},
			env:     []string{"X=new", "Y=1"},
			want:    []string{"HOME=/home", "X=new", "Y=1", "GODEBUG=fips140=on"},
		},
		{name: "rejects GODEBUG override", env: []string{"GODEBUG=x=1"}, wantErr: "must not set GODEBUG"},
		{name: "rejects malformed override", env: []string{"X"}, wantErr: "KEY=value"},
		{name: "rejects duplicate override", env: []string{"X=1", "X=2"}, wantErr: "duplicate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := subprocessEnv(tt.environ, "on", tt.env)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("subprocessEnv error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("subprocessEnv = %q, want %q", got, tt.want)
			}
		})
	}
}
