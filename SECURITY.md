# Security Policy

## Supported Versions

RouteSight is currently in **pre-v1 (`0.x`)** development. Security fixes are applied to the `main` branch and the latest `0.x` pre-release tag.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Instead, use GitHub's **Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a vulnerability" on `github.com/jacobcase/routesight`).

When reporting, please include:

- A description of the vulnerability and affected component (control plane, agent, wire protocol, CLI, or packaging)
- Steps to reproduce or a proof-of-concept
- Potential impact and any suggested remediation

We will acknowledge receipt within 72 hours and coordinate a fix and disclosure timeline with you.

## Security Architecture & Verification

- Full threat model, wire formats, cryptographic constructions, mTLS/authz rules, egress controls, and privilege boundaries are documented in [`docs/security-spec.md`](./docs/security-spec.md).
- Tagged releases publish checksums (`SHA256SUMS`), keyless Sigstore Cosign bundles (`SHA256SUMS.sigstore.json`), SLSA build-provenance attestations, and signed multi-arch container images on `ghcr.io`.
