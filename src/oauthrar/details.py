"""OAuth 2.0 Rich Authorization Requests: parsing, narrowing and hashing.

A client asks for a set of typed authorization details. The server parses them,
validates each detail against policy, refuses denied consent, narrows the amounts
to the policy caps, and finally binds the granted set to the access token through
a canonical hash. Amounts are carried as decimal strings and folded into minor
units with the currency exponent, so the arithmetic never touches floats.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping

CURRENCY_EXPONENT = {
    "JPY": 0,
    "KRW": 0,
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "KWD": 3,
    "BHD": 3,
}
MAX_DETAILS = 8


def _fail(reason):
    return {"ok": False, "reason": reason, "details": [], "hash": None}


def parse_authorization_details(value):
    """Parse the authorization_details claim into unique typed entries."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError("authorization details must be json") from exc
    if not isinstance(value, (list, tuple)) or not value:
        raise ValueError("authorization details must be a non-empty array")
    if len(value) > MAX_DETAILS:
        raise ValueError("too many authorization details")
    out = []
    seen = set()
    for entry in value:
        if not isinstance(entry, Mapping):
            raise ValueError("each authorization detail must be an object")
        detail = dict(entry)
        type_name = detail.get("type")
        if not isinstance(type_name, str) or not type_name:
            raise ValueError("each authorization detail needs a type")
        if type_name in seen:
            raise ValueError("duplicate authorization detail type")
        seen.add(type_name)
        out.append(detail)
    return out


def parse_amount(value, currency):
    """Fold a decimal amount string into minor units for the currency."""
    if not isinstance(currency, str) or not currency:
        raise ValueError("unsupported currency")
    currency = currency.upper()
    exponent = CURRENCY_EXPONENT.get(currency)
    if exponent is None:
        raise ValueError("unsupported currency")
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("amount must be a decimal string")
    text = str(value)
    if not text or text != text.strip():
        raise ValueError("amount must not carry whitespace")
    if any(char not in "0123456789." for char in text):
        raise ValueError("amount must be decimal digits")
    if text.count(".") > 1:
        raise ValueError("amount must carry a single point")
    whole, dot, fraction = text.partition(".")
    if not whole:
        raise ValueError("amount needs a whole part")
    if dot and len(fraction) > exponent:
        raise ValueError("amount carries too many decimals")
    if exponent and len(fraction) < exponent:
        fraction = fraction + "0" * (exponent - len(fraction))
    if not fraction:
        fraction = "0"
    minor = int(whole) * (10 ** exponent) + int(fraction)
    return minor


def canonical_detail(detail):
    """Serialise one detail with sorted keys and no optional whitespace."""
    if not isinstance(detail, Mapping):
        raise ValueError("detail must be a mapping")
    return json.dumps(
        dict(detail), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )


def hash_details(details):
    """Bind a detail list to a token through its canonical representation."""
    if not isinstance(details, (list, tuple)) or not details:
        raise ValueError("details must be a non-empty sequence")
    canonical = json.dumps(
        [dict(item) for item in details],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def validate_detail(detail, policy):
    """Check one detail against the allowed types and the per currency cap."""
    if not isinstance(detail, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("detail and policy must be mappings")
    type_name = detail.get("type")
    allowed = policy.get("types", ())
    if not isinstance(allowed, (list, tuple)):
        raise ValueError("policy types must be a sequence")
    if type_name not in allowed:
        return {"ok": False, "reason": "type"}
    currency = detail.get("currency")
    amount = detail.get("amount")
    if (
        not isinstance(currency, str)
        or isinstance(amount, bool)
        or not isinstance(amount, (str, int))
    ):
        return {"ok": False, "reason": "shape"}
    try:
        minor = parse_amount(amount, currency)
    except ValueError:
        return {"ok": False, "reason": "amount"}
    caps = policy.get("max_amount", {})
    if not isinstance(caps, Mapping):
        raise ValueError("max_amount must be a mapping")
    cap = caps.get(currency.upper())
    if cap is not None and minor > cap:
        return {"ok": False, "reason": "limit"}
    return {"ok": True, "reason": None, "minor": minor, "currency": currency.upper()}


def narrow_details(requested, granted):
    """Prove every granted detail stays inside the requested envelope."""
    if not isinstance(requested, (list, tuple)) or not isinstance(granted, (list, tuple)):
        raise ValueError("requested and granted details must be sequences")
    by_type = {}
    for item in requested:
        if not isinstance(item, Mapping) or not isinstance(item.get("type"), str):
            raise ValueError("requested detail needs a type")
        by_type[item["type"]] = item
    out = []
    for item in granted:
        if not isinstance(item, Mapping) or not isinstance(item.get("type"), str):
            raise ValueError("granted detail needs a type")
        if item["type"] not in by_type:
            raise ValueError("granted detail is not in the request")
        original = by_type[item["type"]]
        currency = item.get("currency")
        requested_currency = original.get("currency")
        if (
            not isinstance(currency, str)
            or not isinstance(requested_currency, str)
            or currency.upper() != requested_currency.upper()
        ):
            raise ValueError("granted currency differs from the request")
        try:
            granted_amount = parse_amount(item.get("amount"), currency)
            requested_amount = parse_amount(original.get("amount"), requested_currency)
        except ValueError as exc:
            raise ValueError("granted amount is not a valid decimal") from exc
        if granted_amount > requested_amount:
            raise ValueError("granted amount exceeds the request")
        out.append(
            {"type": item["type"], "currency": currency.upper(), "amount": granted_amount}
        )
    return out


def authorize(request, policy, state):
    """Run the rich authorization pipeline for one authorization request."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    user = request.get("user")
    if not isinstance(user, str) or not user:
        raise ValueError("request needs a user")
    allowed = policy.get("types")
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise ValueError("policy needs allowed types")
    require_consent = policy.get("require_consent", True)

    try:
        details = parse_authorization_details(request.get("details"))
    except ValueError:
        return _fail("details")

    requested = []
    for detail in details:
        verdict = validate_detail(detail, policy)
        if not verdict["ok"]:
            return _fail(verdict["reason"])
        requested.append(
            {
                "type": detail["type"],
                "currency": verdict["currency"],
                "amount": detail.get("amount"),
            }
        )

    if require_consent:
        consent = state.get("consent", {})
        if not isinstance(consent, Mapping):
            raise ValueError("state consent must be a mapping")
        if consent.get(user) == "denied":
            return _fail("consent")

    granted = [dict(item) for item in requested]
    try:
        narrowed = narrow_details(requested, granted)
    except ValueError:
        return _fail("narrow")

    binding = hash_details(narrowed)

    if require_consent:
        state.setdefault("consent", {})[user] = "granted"

    return {
        "ok": True,
        "reason": None,
        "details": narrowed,
        "hash": binding,
    }