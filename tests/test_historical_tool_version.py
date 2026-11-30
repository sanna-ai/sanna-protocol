"""Historical TypeScript SDK 1.0.0 tool_version admission (spec Section 2.1).

The published TypeScript SDK 1.0.0 wrote ``tool_version: "sanna-ts/1.0.0"`` on
spec_version "1.1" / checks_version "6". The schema admits that exact spelling
only on that exact profile; the bare-semver rule is unchanged everywhere else.
These are schema-only checks on ordinary unsigned instances.
"""
import json
from pathlib import Path

import jsonschema
import pytest

SCHEMA = json.loads(
    (Path(__file__).parent.parent / "schemas" / "receipt.schema.json").read_text()
)
_CURRENT = json.loads(
    (Path(__file__).parent.parent / "fixtures" / "receipts" / "pass-single-check.json").read_text()
)

HISTORICAL = "sanna-ts/1.0.0"

# Ordinary cv6 instance shaped like the TypeScript SDK 1.0.0 default output.
_CV6 = {
    "spec_version": "1.1",
    "tool_version": "1.0.0",
    "checks_version": "6",
    "receipt_id": "4cb75f4c-c071-417b-913a-eab8a2faee8d",
    "correlation_id": "sanna-historical-tool-version",
    "timestamp": "2026-01-01T00:00:00.000Z",
    "inputs": {"query": "What is 2 + 2?", "context": "Arithmetic."},
    "outputs": {"response": "4"},
    "context_hash": "a" * 64,
    "output_hash": "b" * 64,
    "checks": [
        {"check_id": "C1", "name": "Context Contradiction", "passed": True,
         "severity": "info", "evidence": None},
    ],
    "checks_passed": 1,
    "checks_failed": 0,
    "status": "PASS",
    "receipt_fingerprint": "c" * 16,
    "full_fingerprint": "c" * 64,
}


def _with(base, **overrides):
    r = json.loads(json.dumps(base))
    r.update(overrides)
    return r


def _valid(receipt):
    jsonschema.validate(receipt, SCHEMA)


def _invalid(receipt):
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(receipt, SCHEMA)


def test_bare_control_on_historical_profile_valid():
    _valid(_CV6)


def test_historical_spelling_on_historical_profile_valid():
    _valid(_with(_CV6, tool_version=HISTORICAL))


def test_current_fixture_unchanged():
    _valid(_CURRENT)


@pytest.mark.parametrize(
    "spec_version,checks_version",
    [("1.0", "6"), ("1.2", "6"), ("1.1", "5"), ("1.1", "7")],
)
def test_historical_spelling_on_other_legacy_profiles_rejected(spec_version, checks_version):
    # Control: the same profile with a bare version is valid, so the only
    # cause of rejection is the prefixed spelling off its profile.
    _valid(_with(_CV6, spec_version=spec_version, checks_version=checks_version))
    _invalid(_with(_CV6, tool_version=HISTORICAL,
                   spec_version=spec_version, checks_version=checks_version))


def test_historical_spelling_on_current_profile_rejected():
    _invalid(_with(_CURRENT, tool_version=HISTORICAL))
    # Same rejection if a current receipt merely claims the historical
    # spec_version or checks_version alone.
    _invalid(_with(_CURRENT, tool_version=HISTORICAL, spec_version="1.1"))


@pytest.mark.parametrize(
    "tool_version",
    [
        "sanna-ts/1.1.0",
        "sanna-ts/1.3.0",
        "sanna/1.0.0",
        "sanna-ts/1.0.0 ",
        " sanna-ts/1.0.0",
        "SANNA-TS/1.0.0",
        "sanna-ts/1.0",
        "sanna-ts/1.0.0/",
        "sanna-ts1.0.0",
        "v1.0.0",
        "1.0",
        "",
    ],
)
def test_other_spellings_rejected_on_historical_profile(tool_version):
    _invalid(_with(_CV6, tool_version=tool_version))


def test_bare_semver_still_valid_on_other_profiles():
    _valid(_with(_CV6, spec_version="1.2", tool_version="1.0.0"))
    _valid(_with(_CURRENT, tool_version="1.6.0"))


def test_non_string_tool_version_rejected():
    _invalid(_with(_CV6, tool_version=None))
    _invalid(_with(_CV6, tool_version=100))


def test_tool_version_still_required():
    r = _with(_CV6)
    del r["tool_version"]
    _invalid(r)
