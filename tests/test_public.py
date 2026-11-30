"""Public smoke tests for rich authorization request handling."""

from __future__ import annotations

import base64
import hashlib

import pytest

from oauthrar import (
    canonical_detail,
    hash_details,
    parse_amount,
    parse_authorization_details,
)


def test_duplicate_detail_types_are_refused():
    with pytest.raises(ValueError):
        parse_authorization_details(
            [
                {"type": "payment", "currency": "USD", "amount": "1.00"},
                {"type": "payment", "currency": "USD", "amount": "2.00"},
            ]
        )
    parsed = parse_authorization_details(
        '[{"type":"payment","currency":"USD","amount":"1.00"},'
        '{"type":"account","identifier":"123"}]'
    )
    assert [item["type"] for item in parsed] == ["payment", "account"]


def test_every_detail_needs_a_type():
    with pytest.raises(ValueError):
        parse_authorization_details([{"currency": "USD", "amount": "1.00"}])
    with pytest.raises(ValueError):
        parse_authorization_details([{"type": "", "currency": "USD"}])


def test_amounts_use_the_currency_exponent():
    assert parse_amount("10.50", "usd") == 1050
    assert parse_amount("10", "USD") == 1000
    assert parse_amount("10", "JPY") == 10
    with pytest.raises(ValueError):
        parse_amount("10.505", "USD")


def test_canonical_detail_sorts_keys_without_spaces():
    assert canonical_detail({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    assert (
        canonical_detail({"type": "x", "nested": {"b": 1, "a": [1, 2]}})
        == '{"nested":{"a":[1,2],"b":1},"type":"x"}'
    )


def test_hash_binds_the_canonical_representation():
    details = [{"type": "payment", "currency": "USD", "amount": 1050}]
    canonical = '[{"amount":1050,"currency":"USD","type":"payment"}]'
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest())
        .rstrip(b"=")
        .decode("ascii")
    )

    assert hash_details(details) == expected