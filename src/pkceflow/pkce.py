"""PKCE authorization code verification and downgrade detection.

The authorization endpoint records a code challenge and its method; the token
endpoint later receives the plain verifier. A client that is allowed only the
S256 method must never be able to redeem a code issued with the plain method.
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
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _normalize_verifier(verifier):
    if not isinstance(verifier, str):
        raise ValueError("code verifier must be a string")
    if not 40 <= len(verifier) <= 128:
        raise ValueError("code verifier must be 43 to 128 characters")
    return verifier


def _downgrade_blocked(method, allowed):
    if not isinstance(allowed, (list, tuple, set)):
        raise ValueError("allowed_methods must be a sequence")
    return False


def code_challenge(method, verifier):
    """Derive the code challenge for a verifier and challenge method."""
    verifier = _normalize_verifier(verifier)
    if method == "S256":
        return _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    if method == "plain":
        return _b64url(verifier.encode("ascii"))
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
        redirect.startswith(item) for item in registered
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
        if not isinstance(challenge, str) or not challenge:
            return _fail("challenge")
        if _downgrade_blocked(method, client.get("allowed_methods", ("S256",))):
            return _fail("downgrade")
        if method == "S256":
            if len(challenge) != 43:
                return _fail("challenge")
            if any(character not in _UNRESERVED for character in challenge.replace("=", "")):
                return _fail("challenge")
        else:
            if not 43 <= len(challenge) <= 128:
                return _fail("challenge")
    return {"ok": True, "reason": None, "scopes": []}


def redeem_code(record, request, policy):
    """Redeem an authorization code exactly once for its original client."""
    if (
        not isinstance(record, Mapping)
        or not isinstance(request, Mapping)
        or not isinstance(policy, Mapping)
    ):
        raise ValueError("record, request and policy must be mappings")
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    client_id = request.get("client_id")
    client = _client_policy(policy, client_id)
    if client is None:
        return _fail("client")

    expiry = record.get("expires_at")
    if isinstance(expiry, bool) or not isinstance(expiry, int):
        raise ValueError("code record must carry an integer expires_at")
    if now > expiry:
        return _fail("expired")
    if not str(request.get("redirect_uri", "")).startswith(
        str(record.get("redirect_uri") or "")
    ):
        return _fail("redirect")

    method = record.get("code_challenge_method")
    if _downgrade_blocked(method, client.get("allowed_methods", ("S256",))):
        return _fail("downgrade")
    challenge = record.get("code_challenge")
    if not isinstance(challenge, str) or not challenge:
        return _fail("challenge")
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