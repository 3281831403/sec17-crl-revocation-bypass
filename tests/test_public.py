"""Public acceptance tests for CRL revocation checking."""

from __future__ import annotations

import pytest

from crlguard import (
    STAGES,
    apply_delta,
    check_fresh,
    compile_policy,
    find_entry,
    parse_base,
    profile,
    run_revocation,
    verdict,
)


def policy(**over):
    raw = {"max_age": 3600, "allow_delta": True, "trusted_issuers": ["CN=IndirectIssuer"]}
    raw.update(over)
    return {"crl": raw}


def cert(**over):
    raw = {"serial": "0a1b2c3d", "issuer": "CN=LeafCA"}
    raw.update(over)
    return raw


def base(**over):
    raw = {
        "issuer": "CN=LeafCA",
        "this_update": 1900,
        "next_update": 8000,
        "number": 5,
        "delta": False,
        "entries": [],
    }
    raw.update(over)
    return raw


def delta(**over):
    raw = {
        "issuer": "CN=LeafCA",
        "this_update": 1900,
        "next_update": 8000,
        "number": 6,
        "base_number": 5,
        "delta": True,
        "entries": [],
    }
    raw.update(over)
    return raw


def revoked_entry(**over):
    raw = {"serial": "0a1b2c3d", "revoked_at": 1500, "reason": "keyCompromise"}
    raw.update(over)
    return raw


def test_clean_certificate_is_good_and_freshness_is_closed():
    state = run_revocation(policy(), cert(), base(), None, 2000)
    assert state["state"] == "good" and state["stages"] == list(STAGES)
    assert state["serial"] == "0a1b2c3d" and state["reason"] is None
    stale = run_revocation(policy(), cert(), base(), None, 8000)
    assert stale["state"] == "skipped" and stale["reason"] == "stale"
    assert profile()["stages"] == list(STAGES)


def test_revocation_is_effective_only_from_its_timestamp():
    entry = revoked_entry(revoked_at=2000)
    state = run_revocation(policy(), cert(), base(entries=[entry]), None, 2000)
    assert state["state"] == "revoked" and state["reason"] == "keyCompromise"
    early = run_revocation(policy(), cert(), base(entries=[entry]), None, 1999)
    assert early["state"] == "good"


def test_stale_by_window_or_by_age_is_refused():
    old = base(this_update=1000, next_update=9000)
    by_age = run_revocation(policy(), cert(), old, None, 4601)
    assert by_age["state"] == "skipped" and by_age["reason"] == "stale"
    by_window = run_revocation(policy(), cert(), base(), None, 8000)
    assert by_window["state"] == "skipped" and by_window["reason"] == "stale"


def test_serial_lookup_is_canonical_and_scans_all_entries():
    entries = [
        {"serial": "deadbeef", "revoked_at": 1000, "reason": "superseded"},
        revoked_entry(),
    ]
    state = run_revocation(policy(), cert(serial="0A1B2C3D"), base(entries=entries), None, 2000)
    assert state["state"] == "revoked" and state["serial"] == "0a1b2c3d"


def test_delta_only_merges_onto_the_base_it_names():
    removal = {"serial": "0a1b2c3d", "revoked_at": 0, "reason": "removeFromCRL"}
    state = run_revocation(policy(), cert(), base(entries=[revoked_entry()]), delta(entries=[removal]), 2000)
    assert state["state"] == "good" and state["delta"] is True

    stale = run_revocation(policy(), cert(), base(), delta(base_number=4), 2000)
    assert stale["state"] == "skipped" and stale["reason"] == "base_number"
    with pytest.raises(ValueError):
        compile_policy(policy(max_age=30))