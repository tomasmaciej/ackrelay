# Changelog

## v0.1.1

This release focuses on container distribution and release automation. Gateway behavior, the public API, SDK, protocols and Go dependencies remain unchanged.

- Minimal non-root `scratch` image with OCI metadata and license notices.
- Native Linux AMD64 and ARM64 builds and distribution smoke tests.
- Automated publication to GHCR and GitHub Releases using separate RC and stable Git tags.
- Trivy vulnerability checks, CycloneDX SBOMs, SHA256SUMS and verification of public images.
- Documentation for container deployment and release maintenance.

## v0.1.0

Initial release. See [release notes](https://github.com/tomasmaciej/ackrelay/releases/tag/v0.1.0).
