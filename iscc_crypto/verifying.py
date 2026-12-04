import re
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: F401

from iscc_crypto.keys import b58decode_strict, pubkey_decode
from iscc_crypto.signing import ISCC_SIG_VERSION, create_signature_payload, member_type_error

__all__ = [
    "VerificationError",
    "VerificationResult",
    "verify_json",
    "verify_raw",
    "verify_vc",
]


@dataclass(frozen=True)
class VerificationResult:
    """Container for verification results with separate integrity and identity validation"""

    signature_valid: bool
    identity_verified: bool | None = None
    message: str | None = None

    @property
    def is_valid(self) -> bool:
        """Overall validation status - both signature and identity (if checked) must be valid"""
        if self.identity_verified is None:
            return self.signature_valid
        return self.signature_valid and self.identity_verified


class VerificationError(Exception):
    """Raised when signature verification fails"""


def verify_raw(payload, signature, public_key, raise_on_error=True):
    # type: (bytes, str, Ed25519PublicKey, bool) -> VerificationResult
    """
    Verify an EdDSA signature over raw bytes. The signature must be encoded according to
    [RFC8032] with base-58-btc header and alphabet conformant with eddsa-jcs-2022.

    :param payload: Original signed bytes
    :param signature: Multibase encoded signature (z-base58-btc)
    :param public_key: Ed25519PublicKey for verification
    :param raise_on_error: Raise VerificationError on failure instead of returning result
    :return: VerificationResult with status and optional error message
    :raises VerificationError: If signature verification fails and raise_on_error=True
    """
    try:
        if not signature.startswith("z"):
            msg = "Invalid signature format - must start with 'z'"
            return raise_or_return(msg, raise_on_error)

        try:
            raw_signature = b58decode_strict(signature[1:])
        except Exception:
            msg = "Invalid base58 signature encoding"
            return raise_or_return(msg, raise_on_error)

        try:
            public_key.verify(raw_signature, payload)
            return VerificationResult(signature_valid=True, message=None)
        except InvalidSignature:
            msg = "Invalid signature for payload"
            return raise_or_return(msg, raise_on_error)
    except Exception as e:
        msg = f"Verification failed: {e!s}"
        return raise_or_return(msg, raise_on_error)


def verify_json(obj, identity_doc=None, public_key=None, raise_on_error=True, at_time=None):
    # type: (dict, dict|None, str|None, bool, datetime|str|None) -> VerificationResult
    """
    Verify an EdDSA signature on a JSON object using JCS canonicalization.

    - Verifies cryptographic signature (always)
    - Optionally verifies identity ownership (when identity_doc provided)

    The verification process:
    1. Checks the signature object against the ISCC-SIG format constraints (IEP-0019)
    2. Extracts signature and pubkey fields from the document (or uses provided public_key, which must
       equal an embedded pubkey)
    3. Creates a canonicalized hash of the document without the `proof` field
    4. Verifies the signature using the public key from pubkey field or public_key parameter
    5. If identity_doc provided and signature has controller, verifies key ownership (the document id must
       equal the controller and the key must be listed as a Multikey that is not revoked or expired)

    :param obj: JSON object containing signature to verify
    :param identity_doc: Identity document for controller verification (optional)
    :param public_key: Multibase-encoded public key for verification (optional)
    :param raise_on_error: Raise exception on failure instead of returning result
    :param at_time: Attribution time at which the signing key must be valid (timezone-aware datetime or XML
        Schema dateTimeStamp string such as 2026-01-01T00:00:00Z); defaults to now. Pass a trusted earlier
        time, such as the timestamp of a signed and logged ISCC-HUB receipt, to attribute signatures made
        before a key expired or was revoked.
    :return: VerificationResult with signature and identity verification status
    :raises VerificationError: If signature verification fails and raise_on_error=True
    :raises TypeError: If at_time is a naive datetime
    """
    attribution_time = _attribution_time(at_time)

    # Extract required fields
    try:
        signature_obj = obj["signature"]
        if not isinstance(signature_obj, dict):
            msg = "Invalid signature - must be a JSON object"
            return raise_or_return(msg, raise_on_error)
        signature = signature_obj["proof"]
        version = signature_obj["version"]
    except KeyError as e:
        msg = f"Missing required field: {e.args[0]}"
        return raise_or_return(msg, raise_on_error)

    # Validate version
    if version != ISCC_SIG_VERSION:
        msg = f"Invalid signature version: expected '{ISCC_SIG_VERSION}', got '{version}'"
        return raise_or_return(msg, raise_on_error)

    # Reject signature objects that violate the ISCC-SIG format constraints
    constraint_error = _signature_constraint_error(signature_obj)
    if constraint_error:
        return raise_or_return(constraint_error, raise_on_error)

    # A verifier expecting a specific key must reject a signature that embeds a different key
    embedded_pubkey = signature_obj.get("pubkey")
    if public_key is not None and embedded_pubkey is not None and embedded_pubkey != public_key:
        msg = "External public_key does not match signature pubkey"
        return raise_or_return(msg, raise_on_error)

    # Get public key from document or parameter (an embedded pubkey is always the one that must verify)
    pubkey = public_key if embedded_pubkey is None else embedded_pubkey
    if pubkey is None:
        msg = "Missing pubkey field and no public_key parameter provided - cannot verify signature"
        return raise_or_return(msg, raise_on_error)

    # Validate signature format
    if not signature.startswith("z"):
        msg = "Invalid signature format - must start with 'z'"
        return raise_or_return(msg, raise_on_error)

    # Parse and validate public key
    try:
        public_key_obj = pubkey_decode(pubkey)
    except ValueError as e:
        msg = f"Invalid pubkey format: {e!s}"
        return raise_or_return(msg, raise_on_error)

    # Create a copy without the proof property
    doc_without_sig = deepcopy(obj)
    del doc_without_sig["signature"]["proof"]

    # Verify cryptographic signature
    try:
        verification_payload = jcs.canonicalize(doc_without_sig)
        signature_result = verify_raw(verification_payload, signature, public_key_obj, raise_on_error)

        if not signature_result.signature_valid:
            return signature_result

    except Exception as e:
        msg = f"Signature verification failed: {e!s}"
        return raise_or_return(msg, raise_on_error)

    # If no identity document provided, return signature verification result
    if identity_doc is None:
        return VerificationResult(signature_valid=True, identity_verified=None, message=None)

    # Check if signature has controller for identity verification
    if "controller" not in signature_obj:
        # No controller in signature, can't do identity verification
        return VerificationResult(signature_valid=True, identity_verified=None, message=None)

    # Perform identity verification
    try:
        identity_verified = _verify_identity(signature_obj, identity_doc, attribution_time)
        return VerificationResult(
            signature_valid=True,
            identity_verified=identity_verified,
            message=None if identity_verified else "Key not authorized by controller",
        )
    except Exception as e:
        msg = f"Identity verification failed: {e!s}"
        if raise_on_error:
            raise VerificationError(msg)
        return VerificationResult(signature_valid=True, identity_verified=False, message=msg)


_SIGNATURE_MEMBERS = {"version", "proof", "pubkey", "controller", "keyid"}


def _signature_constraint_error(signature_obj):
    # type: (dict) -> str|None
    """
    Check an ISCC-SIG signature object against the format constraints of IEP-0019.

    :param signature_obj: Signature object with at least version and proof
    :return: Error message for the first violated constraint, None if conformant
    """
    unknown = set(signature_obj) - _SIGNATURE_MEMBERS
    if unknown:
        return f"Invalid signature members: {', '.join(sorted(unknown))}"
    type_error = member_type_error(signature_obj)
    if type_error:
        return type_error
    if "controller" in signature_obj and "pubkey" not in signature_obj:
        return (
            "Signature has controller but no pubkey - controller alone cannot identify which key in "
            "identity document was used"
        )
    if "keyid" in signature_obj and "controller" not in signature_obj:
        return "Signature has keyid but no controller"
    return None


def _verify_identity(signature_obj, identity_doc, at_time):
    # type: (dict, dict, datetime) -> bool
    """
    Verify that the signing key is authorized by the identity document.

    The identity document must be the controller's own document (its id equals the controller) and the
    document must list a matching Multikey verification method that is not revoked or expired at the
    attribution time. One such method suffices, independent of the order of methods in the document.

    :param signature_obj: Signature object containing pubkey, controller, and optional keyid
    :param identity_doc: Identity document (DID document or CID) containing verification methods
    :param at_time: Attribution time at which the key must be valid
    :return: True if key is authorized, False otherwise
    :raises ValueError: If the document does not belong to the controller, the controller is empty or every
        matching method is revoked or expired
    """
    pubkey = signature_obj["pubkey"]
    controller = signature_obj["controller"]
    keyid = signature_obj.get("keyid")

    doc_id = identity_doc.get("id")
    if doc_id != controller:
        raise ValueError(f"identity document id {doc_id} does not match controller {controller}")
    # An empty string identifies no controller, also when the identity document repeats it
    if not controller:
        raise ValueError("signature controller is empty")

    # Get verification methods from identity document
    verification_methods = identity_doc.get("verificationMethod", [])
    if not verification_methods:
        return False

    # Look for matching verification method (one valid match suffices, wherever it is listed)
    validity_error = None
    for vm in verification_methods:
        # Check if controller matches
        if vm.get("controller") != controller:
            continue

        # If keyid is specified, check if it matches the verification method id
        if keyid is not None:
            vm_id = vm.get("id")
            # A method without an id cannot be the one a keyid names
            if not vm_id or not isinstance(vm_id, str):
                continue
            # Extract fragment after # for comparison
            vm_fragment = vm_id.split("#")[-1] if "#" in vm_id else vm_id
            if keyid != vm_fragment and keyid != vm_id:
                continue

        # Check if public key matches (the method type determines the key format, only Multikey is supported)
        if _is_multikey(vm) and vm["publicKeyMultibase"] == pubkey:
            try:
                _check_validity_period(vm, at_time)
            except ValueError as e:
                validity_error = validity_error or e
                continue
            return True

    if validity_error:
        raise validity_error
    return False


def verify_vc(doc, raise_on_error=True, identity_doc=None, at_time=None):
    # type: (dict, bool, dict|None, datetime|str|None) -> VerificationResult
    """
    Verify a Data Integrity Proof on a JSON document using EdDSA and JCS canonicalization.

    Note:
        Verification is offline. It does NOT support generic verification of Verifiable Credentials.
        A did:key verificationMethod embeds the public key. Any other verificationMethod (e.g. a did:web
        reference in ISCC-HUB receipts) requires the controller's identity document, which the caller
        resolves beforehand (e.g. with `resolve`).

    Verifies proofs that follow the W3C VC Data Integrity spec (https://www.w3.org/TR/vc-di-eddsa).
    The verification process:

    1. Extracts and validates the proof from the document
    2. Obtains the public key from the verificationMethod, or from identity_doc when provided
    3. Canonicalizes both document and proof options using JCS
    4. Creates a composite hash of both canonicalized values
    5. Verifies the signature against the hash

    With identity_doc, the verificationMethod is retrieved per W3C Controlled Identifiers v1.1: it must belong
    to the document (`id` matches its DID), resolve to a conforming Multikey verification method controlled by
    the document, be authorized under `assertionMethod` (the required proofPurpose) and not be revoked or
    expired. A valid signature then reports `identity_verified=True`, unless the document has an `issuer` (a
    URL or an object with an `id`) that differs from the `id` of identity_doc: the signature is valid but not
    made by the named issuer, which reports `identity_verified=False`.

    :param doc: JSON document with proof to verify
    :param raise_on_error: Raise VerificationError on failure instead of returning result
    :param identity_doc: DID or Controlled Identifier Document of the proof's controller (optional)
    :param at_time: Attribution time at which the signing key must be valid (timezone-aware datetime or XML
        Schema dateTimeStamp string such as 2026-01-01T00:00:00Z); defaults to now. Pass a trusted earlier
        time, such as the timestamp of a signed and logged ISCC-HUB receipt, to attribute proofs made before
        a key expired or was revoked.
    :return: VerificationResult with status and optional error message
    :raises VerificationError: If signature verification fails and raise_on_error=True
    :raises TypeError: If at_time is a naive datetime
    """
    attribution_time = _attribution_time(at_time)
    try:
        # Extract required proof
        try:
            proof = doc["proof"]
        except KeyError:
            msg = "Missing required field: proof"
            return raise_or_return(msg, raise_on_error)

        # Validate proof properties
        if proof.get("type") != "DataIntegrityProof":
            msg = "Invalid proof type - must be DataIntegrityProof"
            return raise_or_return(msg, raise_on_error)

        if proof.get("cryptosuite") != "eddsa-jcs-2022":
            msg = "Invalid cryptosuite - must be eddsa-jcs-2022"
            return raise_or_return(msg, raise_on_error)

        proof_value = proof.get("proofValue")
        if not proof_value or not proof_value.startswith("z"):
            msg = "Invalid proofValue format - must start with 'z'"
            return raise_or_return(msg, raise_on_error)

        # Obtain public key from verification method or identity document
        try:
            pubkey_part = _vc_pubkey(proof, identity_doc, attribution_time)
        except ValueError as e:
            return raise_or_return(str(e), raise_on_error)

        try:
            public_key = pubkey_decode(pubkey_part)
        except ValueError as e:
            msg = f"Invalid public key in verificationMethod: {e!s}"
            return raise_or_return(msg, raise_on_error)

        # Create copy without a proof for verification
        doc_without_proof = deepcopy(doc)
        del doc_without_proof["proof"]

        # Create proof options without proofValue
        proof_options = deepcopy(proof)
        del proof_options["proofValue"]

        # Validate @context if present
        if "@context" in proof_options:
            try:
                doc_context = doc.get("@context", [])
                proof_context = proof_options["@context"]
                # Try list operations - will raise TypeError if not lists
                proof_len = len(proof_context)
                doc_prefix = doc_context[:proof_len]
                if doc_prefix != proof_context:
                    msg = "Document @context must start with all proof @context values in same order"
                    return raise_or_return(msg, raise_on_error)
            except (TypeError, AttributeError):
                msg = "Invalid @context format - must be lists"
                return raise_or_return(msg, raise_on_error)

        # Create verification payload and verify signature
        verification_payload = create_signature_payload(doc_without_proof, proof_options)
        result = verify_raw(verification_payload, proof_value, public_key, raise_on_error)
        if identity_doc is None or not result.signature_valid:
            return result

        # A credential is attributed to its issuer, so the issuer must be the controller of the proof
        issuer_error = _issuer_error(doc, identity_doc)
        if issuer_error and raise_on_error:
            raise VerificationError(issuer_error)
        return VerificationResult(
            signature_valid=True, identity_verified=issuer_error is None, message=issuer_error
        )

    except Exception as e:
        msg = f"Verification failed: {e!s}"
        return raise_or_return(msg, raise_on_error)


def _vc_pubkey(proof, identity_doc, at_time):
    # type: (dict, dict|None, datetime) -> str
    """
    Get the multibase public key for a Data Integrity Proof.

    Without identity_doc the verificationMethod must be a did:key URL, which embeds the key. With identity_doc
    the proofPurpose must be assertionMethod and the key comes from the document's matching verification method,
    which must be listed under assertionMethod. The fragment of a verificationMethod is an identifier, never
    used as the key itself.

    :param proof: DataIntegrityProof object
    :param identity_doc: DID or Controlled Identifier Document of the proof's controller (optional)
    :param at_time: Attribution time at which the key must be valid
    :return: Multibase-encoded public key
    :raises ValueError: If the verificationMethod cannot be resolved to an authorized key
    """
    vm_ref = proof.get("verificationMethod")
    if identity_doc is None:
        if not isinstance(vm_ref, str) or not vm_ref.startswith("did:key:"):
            raise ValueError(
                "Invalid verificationMethod - must start with did:key: unless identity_doc is given"
            )
        return vm_ref.split("#")[0].replace("did:key:", "")

    # Fixed purpose: a proof-supplied purpose must never select which document property grants authorization
    if proof.get("proofPurpose") != "assertionMethod":
        raise ValueError("Invalid proofPurpose - must be assertionMethod")
    vm = _retrieve_verification_method(vm_ref, identity_doc, "assertionMethod", at_time)
    return vm["publicKeyMultibase"]


def _issuer_error(doc, identity_doc):
    # type: (dict, dict) -> str|None
    """
    Check that a credential names the controller of its proof as issuer.

    The proof is verified with a key of identity_doc. A credential that names another issuer would be
    attributed to a party that did not sign it. The issuer is a URL or an object with an id (W3C Verifiable
    Credentials Data Model v2.0). A document without issuer makes no issuer claim, so there is nothing to
    compare.

    :param doc: Document secured by the proof
    :param identity_doc: DID or Controlled Identifier Document of the proof's controller
    :return: Error message if the issuer differs from the identity document id, None otherwise
    """
    if "issuer" not in doc:
        return None
    issuer = doc["issuer"]
    issuer_id = issuer.get("id") if isinstance(issuer, dict) else issuer
    doc_id = identity_doc.get("id")
    if issuer_id != doc_id:
        return f"issuer {issuer_id} does not match identity document {doc_id}"
    return None


def _retrieve_verification_method(vm_ref, identity_doc, relationship, at_time):
    # type: (object, dict, str, datetime) -> dict
    """
    Retrieve an authorized verification method from a controller document.

    Follows steps 6-11 of the "Retrieve Verification Method" algorithm of W3C Controlled Identifiers v1.1
    (https://w3c.github.io/cid/#retrieve-verification-method) and rejects methods that are revoked or
    expired at the attribution time.

    :param vm_ref: Verification method URL with fragment, e.g. did:web:example.com#key-1
    :param identity_doc: Controller document already dereferenced from the URL without fragment
    :param relationship: Verification relationship the method must be associated with
    :param at_time: Attribution time at which the method must be valid
    :return: Verification method object with publicKeyMultibase
    :raises ValueError: If the method cannot be retrieved, is not authorized, or is revoked or expired
    """
    if not isinstance(vm_ref, str) or "#" not in vm_ref:
        raise ValueError("Invalid verificationMethod - must be a URL with a fragment")
    doc_id = identity_doc.get("id")
    if vm_ref.split("#")[0] != doc_id:
        raise ValueError(f"verificationMethod {vm_ref} does not belong to identity document {doc_id}")
    # An empty id identifies no controller, also when the verificationMethod repeats it
    if not doc_id:
        raise ValueError("identity document id is empty")

    vm = _resolve_fragment(identity_doc, vm_ref, doc_id)
    if vm is None:
        raise ValueError(f"verificationMethod {vm_ref} not found in identity document")
    if not all(isinstance(vm.get(prop), str) for prop in ("id", "type", "controller")):
        raise ValueError(f"verificationMethod {vm_ref} is not a conforming verification method")
    if not _is_multikey(vm):
        raise ValueError(
            f"verificationMethod {vm_ref} must be a Multikey with publicKeyMultibase as its only key material"
        )
    if vm["controller"] != doc_id:
        raise ValueError(f"verificationMethod {vm_ref} controller does not match identity document {doc_id}")

    authorized = {_vm_id(entry, doc_id) for entry in identity_doc.get(relationship, [])}
    if vm_ref not in authorized:
        raise ValueError(f"verificationMethod {vm_ref} is not authorized for {relationship}")
    _check_validity_period(vm, at_time)
    return vm


def _resolve_fragment(node, vm_ref, doc_id):
    # type: (object, str, str) -> dict|None
    """
    Find the first map in a controller document whose id matches a verification method URL.

    Implements fragment resolution of W3C Controlled Identifiers v1.1: every map in the document is a
    candidate, matched by absolute id or by bare fragment (`#key-1`).

    :param node: Document or nested value to search
    :param vm_ref: Absolute verification method URL to find
    :param doc_id: Id of the controller document, used to resolve relative ids
    :return: Matching map or None
    """
    if isinstance(node, dict):
        if _vm_id(node, doc_id) == vm_ref:
            return node
        children = list(node.values())
    elif isinstance(node, list):
        children = node
    else:
        return None
    for child in children:
        found = _resolve_fragment(child, vm_ref, doc_id)
        if found is not None:
            return found
    return None


def _vm_id(entry, doc_id):
    # type: (object, str) -> str
    """
    Get the absolute id of a verification method or verification method reference.

    :param entry: Verification method object or id string (absolute or relative like `#key-1`)
    :param doc_id: Id of the identity document, used to resolve relative ids
    :return: Absolute verification method id, empty string if entry has no usable id
    """
    ref = entry.get("id") if isinstance(entry, dict) else entry
    if not isinstance(ref, str):
        return ""
    return f"{doc_id}{ref}" if ref.startswith("#") else ref


def _is_multikey(vm):
    # type: (dict) -> bool
    """
    Check that a verification method is a Multikey whose only key material is publicKeyMultibase.

    Per W3C Controlled Identifiers v1.1 the method type determines the key representation and a method must
    not express the same key material twice, so other types and an additional publicKeyJwk are not accepted.

    :param vm: Verification method object
    :return: True if the method is a Multikey with a publicKeyMultibase string and no publicKeyJwk
    """
    return (
        vm.get("type") == "Multikey"
        and isinstance(vm.get("publicKeyMultibase"), str)
        and "publicKeyJwk" not in vm
    )


def _attribution_time(at_time):
    # type: (datetime|str|None) -> datetime
    """
    Resolve the attribution time at which a verification method must be valid.

    :param at_time: Timezone-aware datetime, XML Schema dateTimeStamp string, or None for now
    :return: Timezone-aware datetime
    :raises TypeError: If at_time is neither a timezone-aware datetime nor a string
    :raises ValueError: If at_time is a string that is not a valid dateTimeStamp
    """
    if at_time is None:
        return datetime.now(timezone.utc)
    if isinstance(at_time, str):
        return _parse_timestamp(at_time)
    if not isinstance(at_time, datetime) or at_time.tzinfo is None:
        raise TypeError("at_time must be a timezone-aware datetime or a string such as 2026-01-01T00:00:00Z")
    return at_time


def _check_validity_period(vm, at_time):
    # type: (dict, datetime) -> None
    """
    Reject a verification method that is revoked or expired at the attribution time.

    Per W3C Controlled Identifiers v1.1 a method must not be used from `revoked` on and proofs are not to be
    verified at or after `expires`. Neither is retroactive: a signature made while the method was valid stays
    attributable when the verifier knows a trustworthy earlier attribution time. Unparsable timestamps fail
    closed.

    :param vm: Verification method object
    :param at_time: Attribution time at which the method must be valid
    :raises ValueError: If the method is revoked or expired, or a timestamp is invalid
    """
    for prop, state in (("revoked", "revoked"), ("expires", "expired")):
        if prop not in vm:
            continue
        try:
            timestamp = _parse_timestamp(vm[prop])
        except (TypeError, ValueError) as e:
            raise ValueError(f"verificationMethod {vm.get('id')} has an invalid {prop} timestamp") from e
        if timestamp <= at_time:
            raise ValueError(f"verificationMethod {vm.get('id')} {state} at {vm[prop]}")


# Lexical space of XML Schema dateTimeStamp (https://www.w3.org/TR/xmlschema11-2/#dateTimeStamp), years 0001-9999
_DATETIMESTAMP = re.compile(
    r"(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])T"
    r"(?:(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])(?:\.(?P<fraction>[0-9]+))?"
    r"|(?P<end_of_day>24:00:00)(?:\.0+)?)"
    r"(?P<zone>Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00))"
)


def _parse_timestamp(value):
    # type: (object) -> datetime
    """
    Parse an XML Schema dateTimeStamp into an aware datetime.

    Accepts exactly the lexical space of the datatype for the years 0001-9999, independent of the Python
    version. End-of-day `24:00:00` is midnight of the following day and fractional seconds are truncated to
    microseconds.

    :param value: Timestamp string such as 2026-01-01T00:00:00Z
    :return: Timezone-aware datetime
    :raises TypeError: If the value is not a string
    :raises ValueError: If the value is not a valid dateTimeStamp
    """
    if not isinstance(value, str):
        raise TypeError("timestamp must be a string")
    match = _DATETIMESTAMP.fullmatch(value)
    if match is None:
        raise ValueError("timestamp must be an XML Schema dateTimeStamp such as 2026-01-01T00:00:00Z")
    ymd = [int(match[name]) for name in ("year", "month", "day")]
    hms = [int(match[name] or 0) for name in ("hour", "minute", "second")]
    microsecond = int((match["fraction"] or "")[:6].ljust(6, "0"))
    zone = match["zone"]
    offset = timedelta() if zone == "Z" else timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    tzinfo = timezone(-offset if zone.startswith("-") else offset)
    try:
        parsed = datetime(*ymd, *hms, microsecond, tzinfo=tzinfo)
        return parsed + timedelta(days=1) if match["end_of_day"] else parsed
    except OverflowError as e:
        raise ValueError("timestamp is out of range") from e


def raise_or_return(msg, raise_on_error):
    # type: (str, bool) -> VerificationResult
    """
    Helper function to handle verification errors consistently.

    :param msg: Error message
    :param raise_on_error: Whether to raise exception or return result
    :return: VerificationResult with signature_valid=False and error message
    :raises VerificationError: If raise_on_error is True
    """
    if raise_on_error:
        raise VerificationError(msg)
    return VerificationResult(signature_valid=False, message=msg)
