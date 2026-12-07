"""CRL revocation checking with a base CRL, an optional delta CRL and freshness.

Stages run in order: policy compile, base CRL parse, delta application,
freshness, serial match, verdict.  The delta stage only merges into the base it
names, the freshness stage revalidates both documents, and the match stage
canonicalises the serial before it compares, so a stale delta or a differently
cased serial can never be turned into a clean verdict.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid revocation state"
STAGES = ("policy", "base", "delta", "fresh", "match", "verdict")
REASONS = ("keyCompromise", "superseded", "removeFromCRL")
MAX_ENTRIES = 8
MAX_AGE_FLOOR = 60
MAX_AGE_CEILING = 86400
NAME = re.compile(r"^CN=[A-Za-z0-9][A-Za-z0-9.-]{1,62}$")
SERIAL = re.compile(r"^[0-9A-Fa-f]{8,40}$")
BASE_KEYS = ("issuer", "this_update", "next_update", "number", "delta", "entries")
DELTA_KEYS = BASE_KEYS + ("base_number",)


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "revoked": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "revoked": False,
        "reason": reason,
    }


def profile():
    """Report stage order and the numeric envelopes of the profile."""
    return {
        "stages": list(STAGES),
        "reasons": list(REASONS),
        "age": [MAX_AGE_FLOOR, MAX_AGE_CEILING],
        "entries": [0, MAX_ENTRIES],
    }


def _load_entries(value):
    entries = []
    for raw in _items(value, 0, MAX_ENTRIES):
        if not isinstance(raw, dict):
            _fail()
        if not {"serial", "revoked_at", "reason"} <= set(raw) <= {"serial", "revoked_at", "reason", "issuer"}:
            _fail()
        serial = _text(raw["serial"], 40, 8)
        if SERIAL.match(serial) is None or serial != serial.lower():
            _fail()
        _int(raw["revoked_at"], 0, 10 ** 9)
        if raw["reason"] not in REASONS:
            _fail()
        entry = {"serial": serial, "revoked_at": raw["revoked_at"], "reason": raw["reason"]}
        if "issuer" in raw:
            if raw["reason"] == "removeFromCRL":
                _fail()
            entry["issuer"] = _text(raw["issuer"], 71)
            if NAME.match(entry["issuer"]) is None:
                _fail()
        entries.append(entry)
    return entries


def compile_policy(document):
    """Compile the revocation policy document."""
    if not isinstance(document, dict) or set(document) != {"crl"}:
        _fail()
    raw = _exact(document["crl"], ("max_age", "allow_delta", "trusted_issuers"))
    max_age = _int(raw["max_age"], MAX_AGE_FLOOR, MAX_AGE_CEILING)
    if not isinstance(raw["allow_delta"], bool):
        _fail()
    issuers = []
    for item in _items(raw["trusted_issuers"], 1, 3):
        text = _text(item, 71)
        if NAME.match(text) is None or text in issuers:
            _fail()
        issuers.append(text)
    return {
        "state": "parsed",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "max_age": max_age,
        "allow_delta": raw["allow_delta"],
        "trusted_issuers": issuers,
    }


def parse_base(parsed, crl, cert_issuer):
    """Parse the base CRL and authorise its issuer for this certificate."""
    if parsed.get("state") != "parsed":
        return parsed
    item = _exact(crl, BASE_KEYS)
    issuer = _text(item["issuer"], 71)
    if NAME.match(issuer) is None:
        _fail()
    this_update = _int(item["this_update"], 0, 10 ** 9)
    next_update = _int(item["next_update"], 0, 10 ** 9)
    if next_update <= this_update:
        _fail()
    number = _int(item["number"], 1, 10 ** 9)
    if item["delta"] is not False:
        _fail()
    entries = _load_entries(item["entries"])
    if any(entry["reason"] == "removeFromCRL" for entry in entries):
        _fail()
    authority = _text(cert_issuer, 71)
    if NAME.match(authority) is None:
        _fail()
    if issuer != authority and issuer not in parsed["trusted_issuers"]:
        return _skip("base", "issuer")
    state = dict(parsed)
    state.update(
        {
            "state": "based",
            "stage": "base",
            "stages": list(STAGES[:2]),
            "base": {
                "issuer": issuer,
                "this_update": this_update,
                "next_update": next_update,
                "number": number,
            },
            "entries": entries,
            "indirect": issuer != authority,
            "cert_issuer": authority,
        }
    )
    return state


def apply_delta(based, delta):
    """Merge a delta CRL into the exact base it names, honouring removal."""
    if based.get("state") != "based":
        return based
    if delta is None:
        state = dict(based)
        state.update(
            {
                "state": "delted",
                "stage": "delta",
                "stages": list(STAGES[:3]),
                "delta_applied": False,
                "crls": [dict(based["base"])],
            }
        )
        return state
    if not based["allow_delta"]:
        return _skip("delta", "disabled")
    item = _exact(delta, DELTA_KEYS)
    if item["delta"] is not True:
        _fail()
    issuer = _text(item["issuer"], 71)
    if NAME.match(issuer) is None:
        _fail()
    this_update = _int(item["this_update"], 0, 10 ** 9)
    next_update = _int(item["next_update"], 0, 10 ** 9)
    if next_update <= this_update:
        _fail()
    number = _int(item["number"], 2, 10 ** 9)
    base_number = _int(item["base_number"], 1, 10 ** 9)
    if issuer != based["base"]["issuer"]:
        return _skip("delta", "issuer")
    if base_number != based["base"]["number"]:
        return _skip("delta", "base_number")
    fresh_entries = _load_entries(item["entries"])
    merged = {entry["serial"]: entry for entry in based["entries"]}
    for entry in fresh_entries:
        if entry["reason"] == "removeFromCRL":
            merged.pop(entry["serial"], None)
        else:
            merged[entry["serial"]] = entry
    ordered = [merged[serial] for serial in sorted(merged)]
    state = dict(based)
    state.update(
        {
            "state": "delted",
            "stage": "delta",
            "stages": list(STAGES[:3]),
            "delta_applied": True,
            "crls": [
                dict(based["base"]),
                {
                    "issuer": issuer,
                    "this_update": this_update,
                    "next_update": next_update,
                    "number": number,
                },
            ],
            "entries": ordered,
        }
    )
    return state


def check_fresh(delted, now):
    """Require every applied CRL to be inside its window and age envelope."""
    if delted.get("state") != "delted":
        return delted
    stamp = _int(now, 0, 10 ** 9)
    for crl in delted["crls"]:
        if stamp < crl["this_update"]:
            return _skip("fresh", "not_yet")
        if stamp >= crl["next_update"]:
            return _skip("fresh", "stale")
        if stamp - crl["this_update"] > delted["max_age"]:
            return _skip("fresh", "stale")
    state = dict(delted)
    state.update(
        {
            "state": "fresh",
            "stage": "fresh",
            "stages": list(STAGES[:4]),
            "now": stamp,
        }
    )
    return state


def find_entry(fresh, cert):
    """Find the revocation entry that applies to this certificate."""
    if fresh.get("state") != "fresh":
        return fresh
    item = _exact(cert, ("serial", "issuer"))
    declared = _text(item["serial"], 40, 8)
    if SERIAL.match(declared) is None:
        _fail()
    serial = declared.lower()
    issuer = _text(item["issuer"], 71)
    if NAME.match(issuer) is None:
        _fail()
    if not fresh["indirect"] and fresh["base"]["issuer"] != issuer:
        return _skip("match", "issuer")
    found = None
    for entry in fresh["entries"]:
        if entry["serial"] != serial:
            continue
        if "issuer" in entry and entry["issuer"] != issuer:
            continue
        if fresh["indirect"] and "issuer" not in entry:
            continue
        if entry["revoked_at"] > fresh["now"]:
            continue
        found = entry
        break
    state = dict(fresh)
    state.update(
        {
            "state": "matched",
            "stage": "match",
            "stages": list(STAGES[:5]),
            "serial": serial,
            "entry": found,
        }
    )
    return state


def verdict(matched):
    """Emit the revocation verdict for the matched entry, if any."""
    if matched.get("state") != "matched":
        return matched
    entry = matched["entry"]
    out = {
        "state": "revoked" if entry is not None else "good",
        "stage": "verdict",
        "stages": list(STAGES),
        "serial": matched["serial"],
        "delta": matched["delta_applied"],
        "number": matched["crls"][-1]["number"],
        "reason": entry["reason"] if entry is not None else None,
    }
    if entry is not None:
        out["revoked_at"] = entry["revoked_at"]
    out["check"] = "crl_" + hashlib.sha256(
        "{0}|{1}|{2}".format(matched["serial"], matched["base"]["number"], entry is not None).encode("ascii")
    ).hexdigest()[:20]
    return out


def run_revocation(document, cert, base, delta, now):
    """Drive policy, base, delta, freshness, match and verdict in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
        authority = _text(cert["issuer"], 71)
    except (ValueError, TypeError, KeyError):
        return _rejected("policy", "malformed_policy")
    try:
        based = parse_base(parsed, base, authority)
    except (ValueError, TypeError, KeyError):
        return _rejected("base", "malformed_base")
    if based["state"] != "based":
        return based
    try:
        delted = apply_delta(based, delta)
    except (ValueError, TypeError, KeyError):
        return _rejected("delta", "malformed_delta")
    if delted["state"] != "delted":
        return delted
    try:
        fresh = check_fresh(delted, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("fresh", "malformed_window")
    if fresh["state"] != "fresh":
        return fresh
    try:
        matched = find_entry(fresh, cert)
    except (ValueError, TypeError, KeyError):
        return _rejected("match", "malformed_cert")
    if matched["state"] != "matched":
        return matched
    try:
        return verdict(matched)
    except (ValueError, TypeError, KeyError):
        return _rejected("verdict", "malformed_verdict")