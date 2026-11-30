# Archived Receipts

This directory contains golden receipt fixtures from prior protocol versions, preserved for:

- **Regression testing** — verifying that verifiers correctly handle receipts from older spec versions
- **SOC 2 audit trail** — evidence that prior receipt formats were well-defined and testable
- **Customer reference** — customers who received receipts under prior protocol versions can use these to understand the format they were given

## Do not reference archived receipts in new tests

Archived receipts MUST NOT be used as expected outputs for new test cases. Use them only for backward-compatibility verification paths.

## Subdirectory notes

### v1.2/

Receipts from protocol version 1.2 (`spec_version="1.2"`). Generated against the v1.2 spec and JSON schema.

**Note:** v1.2 was never released in SDK form. The v1.2 spec document was published but no SDK release produced receipts with `spec_version="1.2"`. These fixtures were generated for spec validation purposes only. Per the v1.3 normative statement, any receipt in the wild claiming `spec_version="1.2"` is spurious.

Files:
- `escalated.json` — receipt with `enforcement.action="escalated"` (see expected-failure note below)
- `fail-halted.json` — receipt with `status="FAIL"` and `enforcement.action="halted"`
- `full-featured.json` — receipt exercising all optional fields
- `pass-single-check.json` — minimal receipt with a single passing check

#### v1.2/escalated.json -- Expected Failure

This fixture was generated under v1.2 (cv=6) with `enforcement.action=escalated`
and `status=PASS`. Sprint 15 (SAN-213/SAN-216/SAN-218) added a cross-field
schema rule requiring `status=WARN` when `enforcement.action=escalated`. The
v1.2 fixture was intentionally NOT regenerated -- rewriting it would fake history.

The test `test_v12_escalated_expected_failure` in `tests/test_archive_fixtures.py`
asserts this fixture FAILS current schema validation with the expected error. If
someone loosens the cross-field rule, that test fails loudly.

Use the [current receipt fixtures](../) for new examples.

### v1.3/

Receipts from protocol version 1.3 (`spec_version="1.3"`, `checks_version="8"`). Generated against the v1.3 spec and JSON schema. Archived when v1.4 fixtures were regenerated using Python SDK v1.4.0.

Files:
- `escalated.json` — receipt with `enforcement.action="escalated"`
- `fail-halted.json` — receipt with `status="FAIL"` and `enforcement.action="halted"`
- `full-featured.json` — receipt exercising all optional fields
- `pass-single-check.json` — minimal receipt with a single passing check

### v1.4/

The [v1.4 fixtures](v1.4/) have `spec_version="1.4"` and `checks_version="9"`. Their fingerprint uses 20 fields. The current v1.5 fixtures use 21 fields at checks version `"10"`. Select the formula recorded in each receipt when verifying historical data. [Checks version history](../../../spec/sanna-specification-v1.5.md#44-checks_version)
