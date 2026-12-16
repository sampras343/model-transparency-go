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

// Package certificate provides certificate-based verification implementations.
package certificate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sigstore/model-signing/pkg/logging"
	"github.com/sigstore/model-signing/pkg/modelartifact"
	"github.com/sigstore/model-signing/pkg/utils"
	"github.com/sigstore/model-signing/pkg/verify"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	sigstoreverify "github.com/sigstore/sigstore-go/pkg/verify"
)

// Ensure CertificateVerifier implements verify.ModelVerifier at compile time.
var _ verify.ModelVerifier = (*CertificateVerifier)(nil)

// CertificateVerifierOptions contains options for high-level certificate-based verification.
//
//nolint:revive
type CertificateVerifierOptions struct {
	ModelPath           string         // ModelPath is the path to the model directory or file to verify.
	SignaturePath       string         // SignaturePath is the path to the signature file.
	IgnorePaths         []string       // IgnorePaths specifies paths to exclude from verification.
	IgnoreGitPaths      bool           // IgnoreGitPaths indicates whether to exclude git-ignored files.
	AllowSymlinks       bool           // AllowSymlinks indicates whether to follow symbolic links.
	IgnoreUnsignedFiles bool           // IgnoreUnsignedFiles allows verification to succeed even if extra files exist.
	Logger              logging.Logger // Logger is used for debug and info output.
	CertificateChain    []string       // CertificateChain is the list of certificate paths for verification.
	LogFingerprints     bool           // LogFingerprints indicates whether to log certificate fingerprints.
	ExpectedSANURIs     []string       // ExpectedSANURIs are URIs that must appear in the signing certificate's SubjectAltName.
}

// CertificateVerifier provides high-level verification with validation.
// Implements the verify.ModelVerifier interface.
//
// Extracts the signing certificate from the bundle, validates the certificate
// chain against user-provided CA certificates, then uses sigstore-go for
// DSSE signature verification via TrustedPublicKeyMaterial.
//
//nolint:revive
type CertificateVerifier struct {
	opts   CertificateVerifierOptions
	logger logging.Logger
}

// NewCertificateVerifier creates a new high-level certificate verifier with validation.
// Validates that required paths exist before returning.
// Returns an error if validation fails.
func NewCertificateVerifier(opts CertificateVerifierOptions) (*CertificateVerifier, error) {
	if err := verify.ValidateVerifierPaths(opts.ModelPath, opts.SignaturePath, opts.IgnorePaths); err != nil {
		return nil, err
	}

	// Validate certificate chains
	if err := utils.ValidateMultiple("certificate chain", opts.CertificateChain, utils.PathTypeFile); err != nil {
		return nil, err
	}

	return &CertificateVerifier{
		opts:   opts,
		logger: logging.EnsureLogger(opts.Logger),
	}, nil
}

// Verify performs the complete verification flow.
//
// Orchestrates:
// 1. Loading the signature bundle from disk
// 2. Extracting and validating the signing certificate from the bundle
// 3. Verifying the certificate chain against user-provided CA certificates
// 4. Verifying the cryptographic signature via sigstore-go
// 5. Extracting the verified payload and comparing with the re-canonicalized model
//
// Returns a Result with success status and message, or an error if verification fails.
func (cv *CertificateVerifier) Verify(_ context.Context) (verify.Result, error) {
	cv.logger.Debugln("Certificate-based verification")
	cv.logger.Debug("  MODEL_PATH:              %s", filepath.Clean(cv.opts.ModelPath))
	cv.logger.Debug("  --signature:             %s", filepath.Clean(cv.opts.SignaturePath))
	cv.logger.Debug("  --ignore-paths:          %v", cv.opts.IgnorePaths)
	cv.logger.Debug("  --ignore-git-paths:      %v", cv.opts.IgnoreGitPaths)
	cv.logger.Debug("  --allow-symlinks:        %v", cv.opts.AllowSymlinks)
	cv.logger.Debug("  --certificate-chain:     %v", cv.opts.CertificateChain)
	cv.logger.Debug("  --log-fingerprints:      %v", cv.opts.LogFingerprints)
	cv.logger.Debug("  --ignore-unsigned-files: %v", cv.opts.IgnoreUnsignedFiles)

	// Step 1: Load bundle and extract any intermediate certs from old bundles
	cv.logger.Debugln("\nStep 1: Loading signature bundle...")

	// Extract intermediate certs from raw bundle JSON before compat transforms
	// discard the x509CertificateChain. Old Python bundles embed the full chain.
	bundleIntermediateCerts, _ := verify.ExtractBundleCertChain(cv.opts.SignaturePath)
	if len(bundleIntermediateCerts) > 0 {
		cv.logger.Warnln("WARNING: Bundle uses X509CertificateChain format (not sigstore-go native). " +
			"Using custom verification path for certificate chain compatibility.")
	}

	bndl, err := verify.LoadBundle(cv.opts.SignaturePath)
	if err != nil {
		return verify.Result{
			Verified: false,
			Message:  fmt.Sprintf("Failed to load bundle: %v", err),
		}, err
	}

	// Step 2: Extract and verify signing certificate
	cv.logger.Debugln("\nStep 2: Verifying certificate chain...")
	signingCert, err := cv.extractAndVerifyCertificate(bndl, bundleIntermediateCerts)
	if err != nil {
		return verify.Result{
			Verified: false,
			Message:  fmt.Sprintf("Certificate verification failed: %v", err),
		}, fmt.Errorf("certificate verification failed: %w", err)
	}

	// Step 3: Verify cryptographic signature
	// Try sigstore-go first (works for key-based bundles). If it fails due to
	// certificate/key type mismatch (bundles with "certificate" verification
	// material), fall back to direct DSSE signature verification.
	cv.logger.Debugln("\nStep 3: Verifying signature...")
	if err := cv.verifySignature(bndl, signingCert); err != nil {
		return verify.Result{
			Verified: false,
			Message:  fmt.Sprintf("Signature verification failed: %v", err),
		}, fmt.Errorf("signature verification failed: %w", err)
	}

	// Step 4: Extract verified payload and compare with model
	if err := verify.ExtractAndCompareModel(bndl, cv.opts.ModelPath, cv.opts.SignaturePath, modelartifact.Options{
		IgnorePaths:    cv.opts.IgnorePaths,
		IgnoreGitPaths: cv.opts.IgnoreGitPaths,
		AllowSymlinks:  cv.opts.AllowSymlinks,
		Logger:         cv.logger,
	}, cv.opts.IgnoreUnsignedFiles, cv.logger); err != nil {
		return verify.Result{
			Verified: false,
			Message:  fmt.Sprintf("Model verification failed: %v", err),
		}, err
	}

	cv.logger.Debugln("  Verification successful")
	return verify.Result{
		Verified: true,
		Message:  "Verification succeeded",
	}, nil
}

// extractAndVerifyCertificate extracts the signing certificate from the bundle's
// verification material and validates it against the user-provided certificate chain.
func (cv *CertificateVerifier) extractAndVerifyCertificate(bndl *bundle.Bundle, bundleIntermediateCerts []*x509.Certificate) (*x509.Certificate, error) {
	// Get the verification content (certificate or public key)
	verificationContent, err := bndl.VerificationContent()
	if err != nil {
		return nil, fmt.Errorf("failed to get verification content: %w", err)
	}

	signingCert := verificationContent.Certificate()
	if signingCert == nil {
		return nil, fmt.Errorf("bundle does not contain a signing certificate")
	}

	if cv.opts.LogFingerprints {
		logCertificateFingerprint("verify", signingCert, cv.logger)
	}

	// Build trust pools from provided certificate chain
	rootPool, intermediatePool, err := cv.buildCertificatePools()
	if err != nil {
		return nil, err
	}

	// Add intermediate certs extracted from old Python bundles' x509CertificateChain.
	// The compat transform converts the chain to a singular certificate, discarding
	// intermediates. We recover them here so the chain can still be validated.
	for _, cert := range bundleIntermediateCerts {
		intermediatePool.AddCert(cert)
	}

	// Verify the certificate chain.
	// Use TSA timestamp if present, otherwise verify against the current
	// time so that expired or not-yet-valid certificates are rejected
	// (spec §8.2: the leaf certificate MUST be within its validity period).
	// A TSA timestamp from signing time still allows verification of
	// signatures made with certificates that have since expired.
	verifyTime := time.Now()
	if tsTime, ok := verify.GetTimestampFromBundle(bndl); ok {
		cv.logger.Debug("  Using TSA timestamp for chain verification: %s", tsTime)
		verifyTime = tsTime
	}

	verifyOpts := x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: intermediatePool,
		CurrentTime:   verifyTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	chains, err := signingCert.Verify(verifyOpts)
	if err != nil {
		return nil, fmt.Errorf("certificate chain verification failed: %w", err)
	}

	if len(chains) == 0 {
		return nil, fmt.Errorf("no valid certificate chains found")
	}

	// Check that the certificate can be used for signing
	if err := validateSigningUsage(signingCert); err != nil {
		return nil, err
	}

	// Check that the certificate identifies the expected signer
	if err := validateSANURIs(signingCert, cv.opts.ExpectedSANURIs); err != nil {
		return nil, err
	}

	return signingCert, nil
}

// validateSANURIs asserts the leaf certificate's SubjectAltName carries every
// expected URI.
//
// Chain-of-trust proves the CA vouched for some leaf, not which one. When the
// caller declares expected SAN URIs (a SPIFFE ID, for example), the signing
// certificate must carry them, otherwise a different but still CA-issued key
// could produce accepted signatures.
func validateSANURIs(cert *x509.Certificate, expected []string) error {
	if len(expected) == 0 {
		return nil
	}

	if len(cert.URIs) == 0 {
		return fmt.Errorf("signing certificate has no SubjectAlternativeName URIs; cannot verify expected signer identity")
	}

	present := make(map[string]struct{}, len(cert.URIs))
	actual := make([]string, 0, len(cert.URIs))
	for _, u := range cert.URIs {
		present[u.String()] = struct{}{}
		actual = append(actual, u.String())
	}

	var missing []string
	for _, want := range expected {
		if _, ok := present[want]; !ok {
			missing = append(missing, want)
		}
	}

	if len(missing) > 0 {
		sort.Strings(missing)
		sort.Strings(actual)
		return fmt.Errorf("signing certificate SubjectAltName is missing expected URI(s): %v (present: %v)", missing, actual)
	}

	return nil
}

// verifySignature verifies the DSSE signature in the bundle using the signing
// certificate's public key.
//
// Hybrid approach:
//  1. Try sigstore-go's verifier with TrustedPublicKeyMaterial (works when
//     bundle has publicKey verification material)
//  2. If sigstore-go rejects the bundle due to certificate/key type mismatch,
//     fall back to direct DSSE verification using the cert's public key
//  3. On direct DSSE verification failure, try paeCompat for v0.2 signatures
func (cv *CertificateVerifier) verifySignature(bndl *bundle.Bundle, signingCert *x509.Certificate) error {
	// Try sigstore-go verification first
	trustedMaterial, err := verify.CreateTrustedPublicKeyMaterial(signingCert.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to create trusted material: %w", err)
	}

	verifier, err := sigstoreverify.NewVerifier(trustedMaterial,
		sigstoreverify.WithNoObserverTimestamps(),
	)
	if err != nil {
		return fmt.Errorf("failed to create verifier: %w", err)
	}

	policy := sigstoreverify.NewPolicy(
		sigstoreverify.WithoutArtifactUnsafe(),
		sigstoreverify.WithKey(),
	)

	_, err = verifier.Verify(bndl, policy)
	if err == nil {
		return nil
	}

	// If the error is NOT due to certificate/key type mismatch, it's a real
	// verification failure — return it directly.
	if !strings.Contains(err.Error(), "expected key signature") {
		return err
	}

	// Fall back to direct DSSE verification.
	cv.logger.Debugln("  Falling back to direct DSSE verification (certificate bundle)...")
	return verify.DSSEWithV02Compat(bndl, signingCert.PublicKey)
}

// buildCertificatePools creates the root and intermediate certificate pools
// from the user-provided certificate chain paths.
func (cv *CertificateVerifier) buildCertificatePools() (*x509.CertPool, *x509.CertPool, error) {
	rootPool := x509.NewCertPool()
	intermediatePool := x509.NewCertPool()

	if len(cv.opts.CertificateChain) == 0 {
		// Use system root certificates if no chain is provided
		systemRoots, err := x509.SystemCertPool()
		if err != nil {
			cv.logger.Debug("Warning: Unable to load system certificates: %v", err)
			return rootPool, intermediatePool, nil
		}
		return systemRoots, intermediatePool, nil
	}

	// Load certificates from provided paths
	for _, certPath := range cv.opts.CertificateChain {
		certBytes, err := os.ReadFile(certPath)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read certificate file %s: %w", certPath, err)
		}

		certs, err := parseCertificates(certBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse certificates from %s: %w", certPath, err)
		}

		for _, cert := range certs {
			if cv.opts.LogFingerprints {
				logCertificateFingerprint("init", cert, cv.logger)
			}

			// Add CA certificates to root pool, others to intermediates
			if cert.IsCA {
				rootPool.AddCert(cert)
			} else {
				intermediatePool.AddCert(cert)
			}
		}
	}

	return rootPool, intermediatePool, nil
}

// validateSigningUsage checks if the certificate can be used for code signing.
//
// The digitalSignature KeyUsage bit or a codeSigning ExtendedKeyUsage entry
// is the signing-purpose signal, and an ExtendedKeyUsage extension, when
// present, restricts the certificate to the listed purposes
// (RFC 5280 4.2.1.12).
func validateSigningUsage(cert *x509.Certificate) error {
	canSign := cert.KeyUsage&x509.KeyUsageDigitalSignature != 0

	if !canSign {
		for _, usage := range cert.ExtKeyUsage {
			if usage == x509.ExtKeyUsageCodeSigning {
				canSign = true
				break
			}
		}
	}

	// An extended key usage, when present, restricts the certificate to the
	// listed purposes (RFC 5280 4.2.1.12). A certificate not marked for code
	// signing must be rejected even when the digitalSignature key usage bit
	// is set, otherwise a TLS (serverAuth) certificate chaining to a trusted
	// root would be accepted for model signing.
	ekuPresent := len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0
	if ekuPresent {
		permitsCodeSigning := false
		for _, usage := range cert.ExtKeyUsage {
			if usage == x509.ExtKeyUsageCodeSigning || usage == x509.ExtKeyUsageAny {
				permitsCodeSigning = true
				break
			}
		}
		if !permitsCodeSigning {
			return fmt.Errorf("signing certificate cannot be used for signing (extended key usage is present but does not permit code signing)")
		}
	}

	if !canSign {
		return fmt.Errorf("signing certificate cannot be used for signing (missing DigitalSignature KeyUsage or CodeSigning ExtKeyUsage)")
	}

	return nil
}

// parseCertificates parses one or more PEM-encoded certificates.
func parseCertificates(certBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	for {
		block, rest := pem.Decode(certBytes)
		if block == nil {
			break
		}

		if block.Type != "CERTIFICATE" {
			certBytes = rest
			continue
		}

		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PEM certificate: %w", err)
		}

		certs = append(certs, cert)
		certBytes = rest
	}

	if len(certs) > 0 {
		return certs, nil
	}

	// If no PEM blocks found, try parsing as raw DER
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate (tried both PEM and DER formats): %w", err)
	}

	return []*x509.Certificate{cert}, nil
}

// logCertificateFingerprint logs the SHA256 fingerprint of a certificate.
func logCertificateFingerprint(location string, cert *x509.Certificate, logger logging.Logger) {
	fingerprint := sha256.Sum256(cert.Raw)
	logger.Info("[%8s] SHA256 Fingerprint: %X", location, fingerprint)
}
