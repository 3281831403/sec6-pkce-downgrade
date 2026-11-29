"""PKCE authorization code verification and downgrade detection.

The authorization endpoint records a code challenge and its method; the token
endpoint later receives the plain verifier. A client that is allowed only the
S256 method must never be able to redeem a code issued with the plain method,
even when the challenge itself matches.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from collections.abc import Mapping
from string import ascii_letters, digits

_UNRESERVED = set(ascii_letters + digits + "-._~")
_METHODS = ("S256", "plain")


def _b64url(raw):
    """base64url encoding without padding (RFC 7636 section 4.2)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _normalize_verifier(verifier):
    if not isinstance(verifier, str):
        raise ValueError("code verifier must be a string")
    if not 43 <= len(verifier) <= 128:
        raise ValueError("code verifier must be 43 to 128 characters")
    if any(character not in _UNRESERVED for character in verifier):
        raise ValueError(
            "code verifier may only contain letters, digits and -._~"
        )
    return verifier


def _downgrade_blocked(method, allowed):
    """A method is a downgrade when the client is not registered for it."""
    if not isinstance(allowed, (list, tuple, set)):
        raise ValueError("allowed_methods must be a sequence")
    return method not in allowed


def code_challenge(method, verifier):
    """Derive the code challenge for a verifier and challenge method."""
    verifier = _normalize_verifier(verifier)
    if method == "S256":
        return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    if method == "plain":
        return verifier
    raise ValueError("unsupported code challenge method")


def verify_code_verifier(verifier, challenge, method):
    """Return whether a verifier matches a previously recorded challenge."""
    if not isinstance(challenge, str) or not challenge:
        raise ValueError("challenge must be a non-empty string")
    expected = code_challenge(method, verifier)
    return hmac.compare_digest(expected, challenge)


def _fail(reason):
    return {"ok": False, "reason": reason, "scopes": []}


def _client_policy(policy, client_id):
    clients = policy.get("clients")
    if not isinstance(clients, Mapping):
        raise ValueError("policy must carry a clients mapping")
    if not isinstance(client_id, str) or client_id not in clients:
        return None
    record = clients[client_id]
    if not isinstance(record, Mapping):
        raise ValueError("client record must be a mapping")
    return record


def _valid_challenge_for_method(challenge, method):
    if not isinstance(challenge, str) or not challenge:
        return False
    if any(character not in _UNRESERVED for character in challenge):
        return False
    if method == "S256":
        return len(challenge) == 43
    return 43 <= len(challenge) <= 128


def validate_authorization_request(request, policy):
    """Validate an authorization request that asks for a code."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    client_id = request.get("client_id")
    client = _client_policy(policy, client_id)
    if client is None:
        return _fail("client")
    if request.get("response_type") != "code":
        return _fail("response_type")
    redirect = request.get("redirect_uri")
    registered = client.get("redirect_uris", ())
    if not isinstance(redirect, str) or not any(
        redirect == item for item in registered
    ):
        return _fail("redirect")
    state = request.get("state")
    if not isinstance(state, str) or not state:
        return _fail("state")
    method = request.get("code_challenge_method")
    challenge = request.get("code_challenge")
    if client.get("require_pkce", True) or challenge is not None:
        if method not in _METHODS:
            return _fail("method")
        if not _valid_challenge_for_method(challenge, method):
            return _fail("challenge")
        if _downgrade_blocked(method, client.get("allowed_methods", ("S256",))):
            return _fail("downgrade")
    return {"ok": True, "reason": None, "scopes": []}


def redeem_code(record, request, policy):
    """Redeem an authorization code exactly once for its original client.

    The function is pure: a rejected redemption never mutates the record, so
    a failed attempt can never mark the code as used and block a legitimate
    retry.
    """
    if (
        not isinstance(record, Mapping)
        or not isinstance(request, Mapping)
        or not isinstance(policy, Mapping)
    ):
        raise ValueError("record, request and policy must be mappings")
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")

    # 1. The code must not have been redeemed before.
    if record.get("used"):
        return _fail("used")

    # 2. Expiry is exclusive: a code expiring at T is expired when now == T.
    expiry = record.get("expires_at")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise ValueError("code record must carry an integer expires_at")
    if now >= expiry:
        return _fail("expired")

    # 3. The requesting client must be registered and own this code.
    client_id = request.get("client_id")
    client = _client_policy(policy, client_id)
    if client is None or record.get("client_id") != client_id:
        return _fail("client")

    # 4. The redirect URI must equal the one recorded at issuance.
    if request.get("redirect_uri") != record.get("redirect_uri"):
        return _fail("redirect")

    # 5. The challenge method must be supported and not a downgrade.
    method = record.get("code_challenge_method")
    if method not in _METHODS:
        return _fail("method")
    if _downgrade_blocked(method, client.get("allowed_methods", ("S256",))):
        return _fail("downgrade")

    challenge = record.get("code_challenge")
    if not _valid_challenge_for_method(challenge, method):
        return _fail("challenge")

    # 6. The verifier must match the recorded challenge.
    try:
        matched = verify_code_verifier(request.get("code_verifier"), challenge, method)
    except ValueError:
        return _fail("verifier")
    if not matched:
        return _fail("verifier")

    scopes = record.get("scopes", [])
    if not isinstance(scopes, (list, tuple)):
        raise ValueError("code record scopes must be a sequence")
    return {"ok": True, "reason": None, "scopes": list(scopes)}
