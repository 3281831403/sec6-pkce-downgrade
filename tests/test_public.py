"""Public smoke tests for PKCE code verification."""

from __future__ import annotations

import base64
import hashlib

import pytest

from pkceflow import code_challenge, redeem_code, verify_code_verifier

VERIFIER = "a" * 43
REDIRECT = "https://app.example.com/cb"


def policy(**overrides):
    value = {
        "now": 1000,
        "clients": {
            "web": {
                "redirect_uris": [REDIRECT],
                "allowed_methods": ("S256",),
            }
        },
    }
    value.update(overrides)
    return value


def record(**overrides):
    value = {
        "client_id": "web",
        "redirect_uri": REDIRECT,
        "code_challenge": code_challenge("S256", VERIFIER),
        "code_challenge_method": "S256",
        "expires_at": 1060,
        "used": False,
        "scopes": ["openid"],
    }
    value.update(overrides)
    return value


def request(**overrides):
    value = {"client_id": "web", "redirect_uri": REDIRECT, "code_verifier": VERIFIER}
    value.update(overrides)
    return value


def test_s256_challenge_is_unpadded_base64url():
    digest = hashlib.sha256(VERIFIER.encode("ascii")).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    assert code_challenge("S256", VERIFIER) == expected


def test_short_verifiers_are_rejected():
    with pytest.raises(ValueError):
        verify_code_verifier("a" * 40, "x" * 43, "S256")


def test_plain_challenge_is_the_verifier():
    assert code_challenge("plain", VERIFIER) == VERIFIER


def test_code_expiry_boundary_is_exclusive():
    result = redeem_code(record(expires_at=1000), request(), policy())

    assert result["ok"] is False
    assert result["reason"] == "expired"


def test_used_codes_cannot_be_redeemed_again():
    result = redeem_code(record(used=True), request(), policy())

    assert result["ok"] is False
    assert result["reason"] == "used"