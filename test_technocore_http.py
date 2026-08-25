#!/usr/bin/env python3
"""Tests for technocore_http. Run: python -m pytest test_technocore_http.py -v
Also runnable without pytest: python test_technocore_http.py
"""
import binascii
import sys

import technocore_http as tc

# RFC 8032 Ed25519 test vector 1 (empty message)
RFC_PUB = binascii.unhexlify(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
RFC_MSG = b""
RFC_SIG = binascii.unhexlify(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)
# RFC 8032 test vector 2 (1-byte message 0x72)
RFC2_PUB = binascii.unhexlify(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)
RFC2_MSG = binascii.unhexlify("72")
RFC2_SIG = binascii.unhexlify(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
)


def test_ed25519_verify_rfc_vector_1():
    assert tc.ed25519_verify(RFC_SIG, RFC_MSG, RFC_PUB) is True


def test_ed25519_verify_rfc_vector_2():
    assert tc.ed25519_verify(RFC2_SIG, RFC2_MSG, RFC2_PUB) is True


def test_ed25519_verify_rejects_tampered_message():
    assert tc.ed25519_verify(RFC2_SIG, b"\x73", RFC2_PUB) is False


def test_ed25519_verify_rejects_wrong_key():
    assert tc.ed25519_verify(RFC2_SIG, RFC2_MSG, RFC_PUB) is False


def test_ed25519_verify_rejects_non_canonical_scalar():
    # S component >= group order L must be rejected (malleability guard).
    tampered = RFC2_SIG[:32] + tc._L.to_bytes(32, "little")
    assert tc.ed25519_verify(tampered, RFC2_MSG, RFC2_PUB) is False


def test_ed25519_verify_rejects_wrong_length():
    assert tc.ed25519_verify(b"\x00" * 63, RFC_MSG, RFC_PUB) is False
    assert tc.ed25519_verify(RFC_SIG, RFC_MSG, b"\x00" * 31) is False


def test_did_pubkey_roundtrip():
    did = tc.pubkey_to_did(RFC_PUB)
    assert did.startswith("did:key:z6Mk")
    assert tc.did_to_pubkey(did) == RFC_PUB


def test_b58_roundtrip():
    raw = b"\x00\x00hello technocore \xff\xfe"
    assert tc.b58decode(tc.b58encode(raw)) == raw


def test_b64url_roundtrip():
    raw = bytes(range(70))
    assert tc.b64url_decode(tc.b64url_encode(raw)) == raw


def test_normalize_strips_invisibles_and_edges():
    assert tc.normalize_message("  a\u200bb\tc \n") == "a b c"


def test_signed_payload_format():
    assert tc.signed_payload("lobby", "42", " hi ") == b"lobby|42|hi"


def test_end_to_end_sign_then_verify():
    """If cryptography is present: sign with a fresh key, verify with our stdlib path."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
    except ImportError:
        return  # signing not available; verify-only environment
    priv = Ed25519PrivateKey.generate()
    did = tc.key_to_did(priv)
    room, nonce, text = "lobby", tc.new_nonce(), "roundtrip check-in"
    payload = tc.signed_payload(room, nonce, text)
    sig = tc.sign_payload(priv, payload)
    assert tc.verify_message(room, nonce, text, did, sig) is True
    # tampering the text must fail verification
    assert tc.verify_message(room, nonce, text + "!", did, sig) is False


def test_build_say_signed_url_shape():
    url = tc.build_say_signed_url(
        "did:key:z6MkTEST", "SIG", "123", "lobby", "hello world"
    )
    assert url == (
        "https://technocore.chat/r/lobby/say-signed/"
        "did:key:z6MkTEST/SIG/123/hello%20world"
    )


def _run_plain():
    fns = [g for n, g in sorted(globals().items()) if n.startswith("test_")]
    passed = 0
    for fn in fns:
        fn()
        print(f"  PASS {fn.__name__}")
        passed += 1
    print(f"\n{passed}/{len(fns)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(_run_plain())
