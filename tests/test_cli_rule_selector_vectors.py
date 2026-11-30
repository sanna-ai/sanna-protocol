"""Spec Section 2.20.4: CLI rule selector vectors.

Valid-data acceptance tests. They check that every vector agrees with an
independent reference derivation of the selector rule and first-match
evaluation (Section 6.6), and that every expected cli surface satisfies the
Section 2.20.3 invariants a verifier enforces (sorted lists, no
delivered/suppressed overlap, reason keys equal to suppressed entries).
Lists are checked as sorted under both code point order (Python readers)
and UTF-16 code unit order (JavaScript readers), and every qualified
selector is ASCII and unchanged by Section 2.14 text canonicalization.
"""
import json
import re
import unicodedata
from fnmatch import fnmatchcase
from pathlib import Path

import pytest

FIXTURE = json.loads(
    (Path(__file__).parent.parent / "fixtures" / "cli-rule-selector-vectors.json").read_text(
        encoding="utf-8"
    )
)
VECTORS = FIXTURE["vectors"]
QUALIFIED = re.compile(r"(?P<binary>[A-Za-z0-9._~-]*)/(?P<index>0|[1-9][0-9]*)")
SPELLED_BINARY = re.compile(r"[A-Za-z0-9._~-]+")
CONSTITUTION_BINARY = re.compile(r"[^/\\*?]+")  # constitution.schema.json


def _utf16_key(s):
    return s.encode("utf-16-be")


def _reason(cmd, visibility):
    if cmd["authority"] == "cannot_execute":
        return "cannot_execute"
    if cmd["authority"] == "must_escalate" and visibility == "suppressed":
        return "escalation_suppressed"
    return None


def _reference_selectors(constitution):
    commands = constitution["cli_permissions"]["commands"]
    visibility = constitution["authority_boundaries"].get("escalation_visibility", "visible")
    reasons = [_reason(c, visibility) for c in commands]
    listings = {}
    for cmd, reason in zip(commands, reasons):
        listings.setdefault(cmd["binary"], set()).add(reason)
    out = []
    for i, (cmd, reason) in enumerate(zip(commands, reasons)):
        b = cmd["binary"]
        if len(listings[b]) == 1 and SPELLED_BINARY.fullmatch(b):
            out.append((b, reason))
        else:
            out.append((f"{b}/{i}" if SPELLED_BINARY.fullmatch(b) else f"/{i}", reason))
    return out


def _first_match(commands, binary, argv):
    joined = " ".join(argv)
    for i, cmd in enumerate(commands):
        pattern = cmd.get("argv_pattern", "*")
        if cmd["binary"] == binary and (pattern == "*" or fnmatchcase(joined, pattern)):
            return i
    return None


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_expected_surface_matches_reference_rule(vector):
    constitution = vector["input"]["constitution"]
    selectors = _reference_selectors(constitution)
    delivered = sorted({s for s, r in selectors if r is None})
    suppressed = sorted({s for s, r in selectors if r is not None})
    reasons = {s: r for s, r in selectors if r is not None}
    assert vector["expected_cli_surface"] == {
        "patterns_delivered": delivered,
        "patterns_suppressed": suppressed,
        "suppression_reasons": reasons,
        "mode": constitution["cli_permissions"]["mode"],
    }


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_expected_surface_passes_section_2_20_3(vector):
    surface = vector["expected_cli_surface"]
    delivered, suppressed = surface["patterns_delivered"], surface["patterns_suppressed"]
    for lst in (delivered, suppressed):
        assert lst == sorted(lst) == sorted(lst, key=_utf16_key)
        assert len(set(lst)) == len(lst)
    assert not set(delivered) & set(suppressed)
    assert set(surface["suppression_reasons"]) == set(suppressed)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_selectors_are_unambiguous(vector):
    commands = vector["input"]["constitution"]["cli_permissions"]["commands"]
    assert all(CONSTITUTION_BINARY.fullmatch(c["binary"]) for c in commands)
    surface = vector["expected_cli_surface"]
    tokens = surface["patterns_delivered"] + surface["patterns_suppressed"]
    # Section 2.14 canonicalization keeps every listed token distinct, so
    # hashes_only lists stay disjoint and duplicate-free.
    canonical = [unicodedata.normalize("NFC", t).strip() for t in tokens]
    assert len(set(canonical)) == len(tokens)
    for token in tokens:
        if "/" not in token:
            # Bare token: a spelled (unreserved ASCII) executable named by at
            # least one rule.
            assert SPELLED_BINARY.fullmatch(token), token
            assert any(c["binary"] == token for c in commands)
            continue
        # Qualified: ASCII, canonicalization-invariant, names exactly the
        # rule at that position (index-only when the name is not spelled).
        match = QUALIFIED.fullmatch(token)
        assert match is not None, token
        assert unicodedata.normalize("NFC", token) == token == token.strip()
        binary = commands[int(match["index"])]["binary"]
        assert match["binary"] == (binary if SPELLED_BINARY.fullmatch(binary) else "")


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_invocations_resolve_to_first_matching_rule(vector):
    constitution = vector["input"]["constitution"]
    commands = constitution["cli_permissions"]["commands"]
    selectors = _reference_selectors(constitution)
    surface = vector["expected_cli_surface"]
    for inv in vector["invocations"]:
        index = _first_match(commands, inv["binary"], inv["argv"])
        if index is None:
            assert inv["expected_selector"] is None and inv["expected_listing"] is None
            continue
        selector, reason = selectors[index]
        assert inv["expected_selector"] == selector
        listing = "delivered" if reason is None else "suppressed"
        assert inv["expected_listing"] == listing
        assert selector in surface[f"patterns_{listing}"]


def test_redacted_surface_keeps_cardinality_and_reason_order():
    vector = next(v for v in VECTORS if "expected_cli_surface_redacted" in v)
    full, redacted = vector["expected_cli_surface"], vector["expected_cli_surface_redacted"]
    assert redacted["patterns_delivered"] == ["<redacted>"] * len(full["patterns_delivered"])
    assert redacted["patterns_suppressed"] == ["<redacted>"] * len(full["patterns_suppressed"])
    assert redacted["aggregate_suppression_reasons"] == [
        full["suppression_reasons"][s] for s in full["patterns_suppressed"]
    ]
    assert "suppression_reasons" not in redacted
