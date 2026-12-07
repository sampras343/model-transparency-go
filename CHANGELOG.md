# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Verify-time certificate validity check: certificate verification now
  evaluates the chain at the current time (or the bundle's TSA timestamp)
  instead of pinning to the signing certificate's notBefore, so expired and
  not-yet-valid signing certificates are rejected per spec §8.2.
- Sign-time certificate validity-window check: signing with an expired or
  not-yet-valid certificate now fails fast with an error naming the violated
  bound, for both file-based and PKCS#11 certificate signing.
- `--tsa-url` flag on keyless `sign sigstore`, adding RFC 3161 timestamp
  support to the Sigstore signer to match the key, certificate, and PKCS#11
  signers.
- Fail-fast key mismatch pre-check on key-based verification: a wrong public
  key now fails with an explicit key-mismatch error naming the bundle's and
  the provided key's hints, instead of a generic signature failure. Legacy
  bundles without a key hint log a warning and verify normally.

## [v0.0.2] - 2026-03-03

### Added

- Cross-platform release binaries for Linux amd64, macOS amd64/arm64, and Windows amd64.

### Changed

- PKCS#11 support is now an optional build tag (`-tags=pkcs11`), following the
  same pattern as OpenTelemetry (`-tags=otel`). Default builds exclude PKCS#11.
- Release binary naming convention changed to `model_transparency_cli_<os>_<arch>`.
- `Containerfile.pkcs11` now always includes the `pkcs11` build tag.

## [v0.0.1] - 2026-02-27

### Added

- CLI tool with `sign` and `verify` commands.
- Support for multiple signing methods: Sigstore, private keys, certificates, and hardware tokens (PKCS#11).
- OCI model image manifest signing and verification.
- Reusable library packages for external integration.
- Example programs for each signing method.

[v0.0.2]: https://github.com/sampras343/model-transparency-go/releases/tag/v0.0.2
[v0.0.1]: https://github.com/sampras343/model-transparency-go/releases/tag/v0.0.1
