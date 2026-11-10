# Changelog

## [0.6.0] - Unreleased

- Added sign command for JSON document signing
- Added verify command for signed JSON files
- Added identity_doc parameter to verify_vc for did:web proofs such as ISCC-HUB receipts
- Added revocation and expiry checks (CID `revoked`/`expires`) with `at_time` for historical attribution
- Changed verify_json to enforce IEP-0019 signature constraints and the expected public key
- Changed identity verification to require a matching identity document id and Multikey verification methods
- Fixed sign_json AUTO emitting keyid without controller
- Added support for Python 3.14 and 3.15
- Added PyPI publishing with trusted publishing and provenance attestations
- Added prek pre-commit hooks and workflow security checks
- Changed development status to Beta
- Changed minimum jcs version to 0.3.0
- Updated dependencies in lock file

## [0.5.0] - 2025-08-13

- Added controller-based verification method support in VC signing
- Updated dependencies in lock file

## [0.4.0] - 2025-07-28

- Added cryptographic nonce generation with embedded node identifier
- Added keygen command for cryptographic key generation
- Added version display in CLI help output
- Added -h as short notation for the help option in CLI
- Added "Getting Started" documentation
- Updated project URLs in pyproject.toml
- Updated version retrieval method

## [0.3.0] - 2025-06-10

- Added CLI for cryptographic identity management with setup, validate-identity, and info commands
- Added signature version tracking for ISCC signatures
- Added URI resolution module with support for did:key, did:web, HTTP(S), and CID documents
- Added validation for Controlled Identifier Documents
- Added ISCC signature specification and example
- Enhanced JSON verification with external public key support
- Migrated from Poetry to UV for dependency management
- Updated GitHub Actions workflow for UV setup

## [0.2.0] - 2024-12-09

- Added https://www.w3.org/TR/vc-di-eddsa/ context injection

## [0.1.0] - 2024-12-09

- Initial alpha release
