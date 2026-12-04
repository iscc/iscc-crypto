# ISCC Signature Specification

This specification defines a simple JSON signature format for ISCC metadata using EdDSA signatures and JSON
Canonicalization Scheme (JCS).

## Why a Custom Signature Format?

The ISCC framework requires a signature format that balances simplicity, flexibility, and standards compliance:

- **Simplicity**: Unlike complex standards like JSON-LD signatures or JWT, ISCC signatures are straightforward
    JSON objects that developers can implement without extensive cryptographic libraries
- **Flexibility**: The format supports three verification modes (proof-only, self-verifying, identity-bound)
    allowing use cases from simple integrity checks to full identity verification
- **Minimal Dependencies**: Uses only Ed25519 and JCS, avoiding heavyweight dependencies like JSON-LD processors
    or JWT libraries
- **Identity Agnostic**: Works with any identity system (DIDs, CIDs, URLs) without requiring specific identity
    infrastructure
- **Backward Compatible**: The simple structure ensures long-term stability and easy migration paths

## Overview

ISCC Signatures add a `signature` object to any JSON document, providing cryptographic integrity and optional
identity attribution. The signature is computed over the entire JSON object using JCS canonicalization.

## Signature Format

```json
{
  "your": "data",
  "signature": {
    "version": "ISCC-SIG v1.0",
    "controller": "<optional-identity-uri>",
    "keyid": "<optional-key-identifier>",
    "pubkey": "<optional-multibase-public-key>",
    "proof": "<multibase-signature>"
  }
}
```

### Fields

- **version** (required): Must be `"ISCC-SIG v1.0"`
- **controller** (optional): URI identifying the key controller (DID or HTTPS URL of a controller document)
- **keyid** (optional): Verification method identifier within the controller document (requires `controller`)
- **pubkey** (conditional): Ed25519 public key in multibase format (z-base58-btc with ED01 prefix); required
    when `controller` is present
- **proof** (required): EdDSA signature in multibase format (z-base58-btc)

### Constraints

A signature object must satisfy all of the following. Verifiers reject signatures that do not:

1. `pubkey`, if present, decodes to 34 bytes: the multicodec prefix `0xed01` followed by a 32-byte Ed25519
    public key
2. `proof` decodes to a 64-byte Ed25519 signature
3. If `controller` is present, `pubkey` is present
4. If `keyid` is present, `controller` is present
5. No members other than those listed above are present
6. The value of each member is a JSON string (`null` does not make a member absent)
7. `pubkey` and `proof` consist of the multibase prefix `z` followed only by characters of the base58-btc
    alphabet (no whitespace)

## Signature Types

### PROOF_ONLY

Minimal signature containing only version and proof. Requires out-of-band public key for verification.

### SELF_VERIFYING

Includes the public key for standalone verification without external dependencies.

### IDENTITY_BOUND

Includes controller URI and public key for full attribution and identity verification.

### AUTO (default)

Not a signature type of the specification but a convenience of this implementation: produces an IDENTITY_BOUND
signature when the keypair has a controller and a SELF_VERIFYING signature otherwise.

## Signing Process

1. Ensure input JSON has no existing `signature` field
2. Create a copy and add `signature` object with:
    - `version`: "ISCC-SIG v1.0"
    - Optional fields based on signature type
3. Canonicalize the entire object using JCS
4. Sign the canonical bytes with Ed25519
5. Encode signature as multibase (z-base58-btc)
6. Add signature to `signature.proof` field

## Verification Process

1. Extract and validate `signature` object:
    - Check `version` equals "ISCC-SIG v1.0"
    - Check the constraints listed above
    - Extract `proof` field
2. Obtain public key from:
    - `signature.pubkey` field (if present)
    - External parameter (if provided); if `signature.pubkey` is also present, both must be equal
3. Create copy without `signature.proof` field
4. Canonicalize using JCS
5. Verify EdDSA signature against canonical bytes

## Identity Verification (Optional)

The identity document (a W3C Controlled Identifier Document or DID document) is obtained by dereferencing
`signature.controller`: a `did:key` or `did:web` URI per its DID method, an HTTPS URL by fetching the document
published there. Plain HTTP URLs are not dereferenced and redirects are followed only to HTTPS URLs.

When an identity document is provided:

1. Check if `signature.controller` exists
2. Verify the identity document's `id` equals `signature.controller`
3. Verify the public key is authorized in the identity document's `verificationMethod` array
4. Match verification methods by:
    - Same controller URI AND
    - Type `Multikey` with `publicKeyMultibase` as its only key material (no `publicKeyJwk`) AND
    - Same public key value (publicKeyMultibase)
    - If `keyid` is provided: also match against verification method's id or the fragment of that id
    - If `keyid` is absent: the public key itself acts as the identifier
5. Verify the matched verification method is not revoked or expired: if it has a `revoked` or `expires` property
    (see [Controlled Identifiers v1.1](https://w3c.github.io/cid/)), the timestamp must be later than the
    attribution time. Timestamps that are not a valid XML Schema `dateTimeStamp` fail verification. If several
    verification methods match, one that is neither revoked nor expired is sufficient.

The attribution time is the time of verification, unless the verifier has trustworthy evidence that the
signature existed earlier, such as the timestamp of a signed and logged ISCC-HUB receipt; the verifier then uses
that earlier time (the `at_time` parameter of `verify_json` and `verify_vc`). `revoked` and `expires` are not
retroactive: a signature created while its key was valid remains attributable. Controllers that rotate keys
should keep the retired verification method in their document and set its `expires` property rather than remove
it.

Controllers should list signing keys under the `assertionMethod` verification relationship of their document;
verifiers may require this.

## Implementation Requirements

- **Cryptography**: Ed25519 signatures per RFC 8032
- **Canonicalization**: JSON Canonicalization Scheme (RFC 8785)
- **Identity documents**: W3C Controlled Identifiers v1.1 (https://w3c.github.io/cid/)
- **Encoding**: Multibase z-base58-btc for keys and signatures
- **Public Keys**: 34-byte format with 2-byte ED01 prefix + 32-byte key
- **Signatures**: 64-byte Ed25519 signatures

## ISCC Signature Example

### Keypair Information

- **Public Key**: `z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx`
- **Secret Key**: `z3u2So9EAtuYVuxGog4F2ksFGws8YT7pBPs4xyRbv3NJgrNA`
- **Controller**: `did:web:crypto.iscc.codes:alice`

### Controlled Identity Document

Must be published at https://crypto.iscc.codes/alice/did.json:

```json
{
  "id": "did:web:crypto.iscc.codes:alice",
  "verificationMethod": [
    {
      "id": "did:web:crypto.iscc.codes:alice#z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx",
      "type": "Multikey",
      "controller": "did:web:crypto.iscc.codes:alice",
      "publicKeyMultibase": "z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx"
    }
  ],
  "authentication": [
    "did:web:crypto.iscc.codes:alice#z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx"
  ],
  "assertionMethod": [
    "did:web:crypto.iscc.codes:alice#z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx"
  ],
  "capabilityDelegation": [
    "did:web:crypto.iscc.codes:alice#z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx"
  ],
  "capabilityInvocation": [
    "did:web:crypto.iscc.codes:alice#z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx"
  ]
}
```

### Document to be Signed

```json
{
  "@context": "http://purl.org/iscc/context",
  "@type": "VideoObject",
  "$schema": "http://purl.org/iscc/schema",
  "iscc": "ISCC:KACYPXW445FTYNJ3CYSXHAFJMA2HUWULUNRFE3BLHRSCXYH2M5AEGQY",
  "name": "The Never Ending Story",
  "description": "a 1984 fantasy film co-written and directed by *Wolfgang Petersen*"
}
```

### Example: IDENTITY_BOUND Signature

Includes controller URI and public key for full attribution.

```json
{
  "@context": "http://purl.org/iscc/context",
  "@type": "VideoObject",
  "$schema": "http://purl.org/iscc/schema",
  "iscc": "ISCC:KACYPXW445FTYNJ3CYSXHAFJMA2HUWULUNRFE3BLHRSCXYH2M5AEGQY",
  "name": "The Never Ending Story",
  "description": "a 1984 fantasy film co-written and directed by *Wolfgang Petersen*",
  "signature": {
    "version": "ISCC-SIG v1.0",
    "controller": "did:web:crypto.iscc.codes:alice",
    "pubkey": "z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx",
    "proof": "z3fVSTAfmNZTp1unwoXsyQa9sUx7gAxaZVavBLEPA5muup5ukxbCrirS8jcuhKzvQ3kp6UCJz2RA5wkZhYZ49o5wr"
  }
}
```

## Test Vectors

Ed25519 signature generation is deterministic. Conforming implementations must reproduce the following
signatures for the document `{"hello": "world"}` with the keypair above, where `payload` is the JCS-canonical
UTF-8 signing input and `proof` is the resulting signature value:

```
PROOF_ONLY
payload: {"hello":"world","signature":{"version":"ISCC-SIG v1.0"}}
proof:   z5mGkSPsC8bSah37m7RfPsBDYSCWnJQbQYBAZQD9r2THDhSJqN5uzsXD2fvnKMswjCs6rMgwS4QK9z712GgdDceSu

SELF_VERIFYING
payload: {"hello":"world","signature":{"pubkey":"z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx","version":"ISCC-SIG v1.0"}}
proof:   z5D274u1mgx4zgWgDZb2iJJJMGTPwDh6EgJjFdcTSwyXMH13Sb4HqmBF9JJRFTr7NJnpxHb2d4uvLZngdAoMeFDnk

IDENTITY_BOUND
payload: {"hello":"world","signature":{"controller":"did:web:crypto.iscc.codes:alice","pubkey":"z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx","version":"ISCC-SIG v1.0"}}
proof:   z52f1T5wnmgAWVFz84PmCzF74s6PQRaSFZxo4GzBfEaZ95P4nMgvJVN37BHNxjjyxuUmGmptoAP8kBDxZ3C7XhoJP
```
