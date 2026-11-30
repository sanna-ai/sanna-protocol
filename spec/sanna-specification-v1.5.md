# Sanna Reasoning Receipt Specification v1.5

**Status:** Draft
**Version:** 1.5.0
**Date:** 2026-04-30
**Reference implementation:** sanna v1.5.0 (emits `checks_version` `"10"` when `agent_identity` is supplied, `"9"` otherwise; see Section 4.4)

---

## Abstract

Sanna is trust infrastructure for AI agents. This document specifies
the Sanna Reasoning Receipt format, the Constitution policy format,
the canonical fingerprint construction algorithm, the canonicalization
rules for cross-implementation byte parity, the Ed25519 signing
protocol, and the verification protocol.

Conforming implementations produce portable cryptographic receipts
that third parties can verify offline. The fingerprint algorithm is
deterministic across implementations using Sanna Canonical JSON
(derived from, but not byte-identical to, [RFC8785]; Section 3) and
SHA-256 hashing. Receipts may be chained via parent_receipts to
form auditable governance trails.

This specification is published as an open specification for AI
agent governance under the Apache 2.0 license. Reference
implementations exist in Python and TypeScript SDKs that emit
byte-identical receipts for equivalent inputs.

---

## 1. Introduction

Sanna is trust infrastructure for AI agents. It checks reasoning during
execution, halts when constraints are violated, and generates portable
cryptographic receipts proving governance was enforced.

This document specifies the **Reasoning Receipt** format, the
**Constitution** format, the **fingerprint construction algorithm**,
the **canonicalization rules**, and the **verification protocol**.

Conforming implementations MUST produce receipts that validate against
the receipt JSON schema (`receipt.schema.json`) and MUST implement the
fingerprint algorithm exactly as described in Section 4.

### 1.1 Terminology

| Term | Definition |
|------|-----------|
| Receipt | Immutable artifact recording governance evaluation for a single AI action |
| Constitution | Policy document defining agent boundaries, invariants, and enforcement rules |
| Fingerprint | Deterministic SHA-256 hash of receipt content fields |
| Check | A single evaluation of one invariant against agent inputs/outputs |
| Enforcement | The action taken in response to check results (halt, warn, log, allow) |
| Correlation ID | Unique identifier linking a receipt to the originating action |

### 1.2 Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in
BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all
capitals, as shown here.

---

## 2. Receipt Format

A reasoning receipt is a JSON object. The normative schema is
`receipt.schema.json` (JSON Schema 2020-12).

### 2.1 Required Fields

Every receipt MUST contain the following fields:

| Field | Type | Description |
|-------|------|-------------|
| `spec_version` | string | Specification version (`"1.4"`) |
| `tool_version` | string | Bare semver of the tool that generated this receipt (e.g. `"1.4.0"`). Historical exception: verifiers MUST accept `"sanna-ts/1.0.0"`, the default written by the published TypeScript SDK 1.0.0, on its exact `spec_version` `"1.1"` / `checks_version` `"6"` profile only, verified against the original signed bytes. Generators MUST NOT emit it. No other prefixed spelling or profile is admitted. |
| `checks_version` | string | Integer string; increment when check semantics change |
| `receipt_id` | string | UUID v4 (lowercase hex, dashes) |
| `receipt_fingerprint` | string | Truncated 16-hex SHA-256 (see Section 4) |
| `full_fingerprint` | string | Full 64-hex SHA-256 (see Section 4) |
| `correlation_id` | string | Unique identifier for the originating action. MUST NOT contain the pipe character `|` (U+007C), as this character is used as the field delimiter in the fingerprint computation. Implementations MUST validate this constraint. |
| `timestamp` | string | ISO 8601 date-time when receipt was generated |
| `inputs` | object | Inputs to the AI system (`query`, `context`, and any additional properties) |
| `outputs` | object | Outputs from the AI system (`response` and any additional properties) |
| `context_hash` | string | Full 64-hex SHA-256 of Sanna Canonical JSON of the entire `inputs` object (including all additionalProperties) |
| `output_hash` | string | Full 64-hex SHA-256 of Sanna Canonical JSON of the entire `outputs` object (including all additionalProperties) |
| `checks` | array | Array of `CheckResult` objects (see Section 2.3) |
| `checks_passed` | integer | Count of checks where `passed == true` |
| `checks_failed` | integer | Count of checks where `passed == false` |
| `status` | string | Overall status: `"PASS"`, `"WARN"`, `"FAIL"`, or `"PARTIAL"` |
| `enforcement_surface` | string | Governance surface that produced this receipt (see Section 2.16.1). Participates in fingerprint computation (field 15). |
| `invariants_scope` | string | Scope of invariants that ran during receipt generation (see Section 2.16.2). Participates in fingerprint computation (field 16). |
| `tool_name` | string | Canonical SDK identifier (see Section 2.17.1). REQUIRED at checks_version >= 9 (v1.4+). Participates in fingerprint computation (field 17). |

### 2.2 Optional Fields

| Field | Type | Description |
|-------|------|-------------|
| `evaluation_coverage` | object/null | Invariant coverage metrics |
| `constitution_ref` | object/null | Provenance of the governing constitution (see Section 2.6) |
| `enforcement` | object/null | Enforcement outcome (see Section 2.5). Present when a constitution is loaded and enforcement is triggered. MAY be null or absent when no enforcement action was taken. |
| `receipt_signature` | object/null | Ed25519 cryptographic signature |
| `authority_decisions` | array/null | Authority boundary decisions (see Section 2.7). OPTIONAL -- present only in gateway mode. |
| `escalation_events` | array/null | Escalation audit trail (see Section 2.8). OPTIONAL -- present only in gateway mode. |
| `source_trust_evaluations` | array/null | Trust tier evaluations (see Section 2.9). OPTIONAL -- present only when structured context with trust tiers is provided. |
| `input_hash` | string/null | Receipt Triad: SHA-256 of action context (see Section 7) |
| `reasoning_hash` | string/null | Receipt Triad: SHA-256 of agent justification (see Section 7) |
| `action_hash` | string/null | Receipt Triad: SHA-256 of tool call and arguments (see Section 7) |
| `assurance` | string/null | Receipt Triad assurance level (`"full"`, `"partial"`) (see Section 7) |
| `parent_receipts` | array/null | Array of `full_fingerprint` strings from parent receipts for receipt chaining (see Section 2.12). Participates in fingerprint computation. |
| `workflow_id` | string/null | Opaque string grouping related receipts into a workflow (see Section 2.13). Participates in fingerprint computation. |
| `content_mode` | string/null | Content handling mode: `"full"`, `"redacted"`, or `"hashes_only"` (see Section 2.14). Metadata only -- does NOT participate in fingerprint computation. |
| `content_mode_source` | string/null | Origin of the content_mode value: `"local_config"`, `"cloud_tenant"`, or `"override"` (see Section 2.14). Metadata only -- does NOT participate in fingerprint computation. |
| `extensions` | object | Reverse-domain-namespaced vendor metadata |
| `identity_verification` | object/null | Identity claim verification results (see Section 2.10) |
| `agent_model` | string/null | LLM model identifier (see Section 2.18.1). Nullable for explicit opt-out; absent = not captured. Participates in fingerprint (field 18 at v1.4+). |
| `agent_model_provider` | string/null | LLM model provider (see Section 2.18.2). Nullable. Participates in fingerprint (field 19 at v1.4+). |
| `agent_model_version` | string/null | LLM model snapshot/revision identifier (see Section 2.18.3). Nullable. Participates in fingerprint (field 20 at v1.4+). |

Receipts MUST NOT contain fields not defined in the schema
(`additionalProperties: false`).

### 2.3 CheckResult

Each element of the `checks` array MUST contain:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `check_id` | string | Yes | Pattern: `^(C[1-5]|INV_.+|sanna\..+)$` (alternation of three forms: legacy C1-C5, custom INV_ prefix, or namespaced sanna. prefix) |
| `name` | string | Yes | Human-readable check name |
| `passed` | boolean | Yes | Whether the check passed |
| `severity` | string | Yes | `"info"`, `"warning"`, `"critical"`, `"high"`, `"medium"`, `"low"` |
| `evidence` | string/null | No | Failure evidence snippets |
| `details` | string/null | No | Additional details |
| `triggered_by` | string/null | No | Invariant ID that triggered this check |
| `enforcement_level` | string/null | No | `"halt"`, `"warn"`, `"log"` |
| `constitution_version` | string/null | No | Constitution version |
| `status` | string/null | No | `"NOT_CHECKED"`, `"ERRORED"`, `"FAILED"` |
| `reason` | string/null | No | Explanation of status |
| `check_impl` | string/null | No | Namespaced implementation ID |
| `replayable` | boolean/null | No | Whether check is deterministically replayable |

### 2.4 Status Computation

The `status` field MUST be computed from `checks` as follows:

1. Partition checks into evaluated and non-evaluated. A check is
   **non-evaluated** if `status` is `"NOT_CHECKED"` or `"ERRORED"`.
2. `checks_passed` = count of evaluated checks where `passed == true`.
3. `checks_failed` = count of evaluated checks where `passed == false`.
4. If any evaluated check has `passed == false` and
   `severity` in `{"critical", "high"}`: `status = "FAIL"`.
5. Else if any evaluated check has `passed == false` and
   `severity` in `{"warning", "medium", "low"}`: `status = "WARN"`.
6. Else if any non-evaluated checks exist and no failures: `status = "PARTIAL"`.
7. Otherwise: `status = "PASS"`.

The severity hierarchy for status computation is:
- **FAIL-level severities:** `"critical"`, `"high"`
- **WARN-level severities:** `"warning"`, `"medium"`, `"low"`
- **Neutral severities:** `"info"` (does not affect status)

Non-evaluated checks (`NOT_CHECKED`, `ERRORED`) MUST NOT be counted in
`checks_passed` or `checks_failed`.

### 2.5 Enforcement Object

When a constitution is loaded and enforcement is triggered, the
`enforcement` field SHOULD be present. The `enforcement` field MAY be
null or absent when no enforcement action was taken (e.g., all checks
passed with no halt/warn enforcement configured):

| Field | Type | Description |
|-------|------|-------------|
| `action` | string | `"halted"`, `"warned"`, `"allowed"`, `"escalated"` |
| `reason` | string | Human-readable reason |
| `failed_checks` | array | Check IDs that triggered enforcement |
| `enforcement_mode` | string | `"halt"`, `"warn"`, `"log"` |
| `timestamp` | string | ISO 8601 date-time |
| `halt_reason` | string/null | Machine-readable halt categorization when `action="halted"`. See Section 2.23 |
| `constitution_status_evidence` | object/null | Audit-quality binding for constitution-revocation halts. See Section 2.23 |

### 2.6 Constitution Reference

When a constitution is loaded, `constitution_ref` SHOULD be present:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `document_id` | string | Yes | `{agent_name}/{version}` |
| `policy_hash` | string | Yes | SHA-256 hex (16 or 64 chars) |
| `version` | string/null | No | Constitution version |
| `source` | string/null | No | Load path |
| `approved_by` | string/array/null | No | Email(s) of constitution approver(s) |
| `approval_date` | string/null | No | ISO 8601 date of approval |
| `approval_method` | string/null | No | Method used for approval |
| `signature` | string/null | No | Base64-encoded constitution Ed25519 signature value |
| `key_id` | string/null | No | 64-hex SHA-256 key identifier |
| `signed_by` | string/null | No | Human-readable signer identity |
| `signed_at` | string/null | No | ISO 8601 date-time of signing |
| `scheme` | string/null | No | `"constitution_sig_v1"` |
| `signature_verified` | boolean/string/null | No | `true`, `false`, `"no_signature"` |
| `constitution_approval` | object/null | No | Approval status (see schema `oneOf` variants: full approved record, minimal `{"status": "unapproved"}`, or null) |

`constitution_approval` is mutable metadata and MUST NOT be included in
the fingerprint hash (see Section 4.2). However, it IS included in the
receipt signature -- the signature covers the entire receipt (including
`constitution_approval`) except the `receipt_signature.signature` value
itself.

### 2.7 Authority Decisions

OPTIONAL -- present only in gateway mode.

Each element of the `authority_decisions` array MUST contain:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `action` | string | Yes | Tool name or action that was evaluated |
| `params` | object/null | No | Tool parameters (additionalProperties allowed) |
| `decision` | string | Yes | `"halt"`, `"allow"`, `"escalate"`, `"modify_with_constraints"` |
| `reason` | string | Yes | Human-readable reason for the decision |
| `boundary_type` | string | Yes | `"cannot_execute"`, `"must_escalate"`, `"can_execute"`, `"uncategorized"` |
| `escalation_target` | object/null | No | Target configuration with `type` field (`"log"`, `"webhook"`, `"callback"`) |
| `timestamp` | string | Yes | ISO 8601 date-time |
| `tool_input_original` | string or object | Conditional | Input the agent submitted before transformation. REQUIRED when `decision` is `"modify_with_constraints"`. |
| `tool_input_transformed` | string or object | Conditional | Input actually passed to the tool after transformation. REQUIRED when `decision` is `"modify_with_constraints"`. |
| `transformations_applied` | array of objects | Conditional | Each object: `{type: string, target_field: string, rationale: string}`. REQUIRED when `decision` is `"modify_with_constraints"`. |

**MODIFY parameter recording (v1.5+, normative):** Receipts using
`modify_with_constraints` MUST record both the original and transformed
inputs plus the list of applied transformations. Without these fields,
a runtime parameter rewrite is not auditable -- the auditor sees the
transformed input and cannot reconstruct the original input the agent
intended.

### 2.8 Escalation Events

OPTIONAL -- present only in gateway mode.

Each element of the `escalation_events` array MUST contain:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `action` | string | Yes | Tool name or action that triggered escalation |
| `condition` | string | Yes | Escalation condition from constitution |
| `target_type` | string | Yes | `"log"`, `"webhook"`, `"callback"` |
| `success` | boolean | Yes | Whether escalation delivery succeeded |
| `details` | object/null | No | Additional delivery details |
| `timestamp` | string | Yes | ISO 8601 date-time |

### 2.9 Source Trust Evaluations

OPTIONAL -- present only when structured context with trust tiers
is provided.

Each element of the `source_trust_evaluations` array MUST contain:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `source_name` | string | Yes | Name of the data source |
| `trust_tier` | string | Yes | `"tier_1"`, `"tier_2"`, `"tier_3"`, `"untrusted"`, `"unclassified"` |
| `evaluated_at` | string | Yes | ISO 8601 date-time |
| `verification_flag` | boolean/null | No | Whether verification is recommended (true for tier_2) |
| `context_used` | boolean/null | No | Whether the source was used in check evaluation |

### 2.10 Identity Verification

OPTIONAL -- present only when the constitution has identity claims.

The `identity_verification` object contains:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `total_claims` | integer | Yes | Total number of identity claims |
| `verified` | integer | Yes | Number of verified claims |
| `failed` | integer | Yes | Number of failed verifications |
| `unverified` | integer | Yes | Number of unverified claims (no key or no signature) |
| `all_verified` | boolean | Yes | Whether all claims are verified |
| `claims` | array | Yes | Per-claim status records |

Each element of the `claims` array contains:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `provider` | string | Yes | Identity provider name |
| `claim_type` | string | Yes | Type of identity claim |
| `credential_id` | string | Yes | Credential identifier |
| `status` | string | Yes | `"verified"`, `"unverified"`, `"failed"`, `"expired"`, `"no_key"` |

`identity_verification` is NOT included in the receipt fingerprint. It
is verified separately and appended after fingerprint computation.

### 2.11 Redaction Markers

When a receipt field contains PII that has been redacted by the gateway,
the original value is replaced with a **Redaction Marker** object before
the receipt is signed. Because the marker is applied before signing, the
receipt's `context_hash`, `output_hash`, fingerprint, and signature all
cover the marker -- not the original content.

#### 2.11.1 Redaction Marker Schema

A redaction marker is a JSON object with the following structure:

```json
{
  "__redacted__": true,
  "original_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `__redacted__` | boolean | Yes | MUST be `true`. Identifies this object as a redaction marker. |
| `original_hash` | string | Yes | The SHA-256 hex digest of the Unicode Normalization Form C (NFC)-normalized original value. Format: `[a-f0-9]{64}` (64 lowercase hexadecimal characters, bare digest with no prefix). |

The `original_hash` is computed as follows:

1. Apply Unicode NFC normalization (UAX #15) to the original string value.
2. Encode the normalized string as UTF-8 bytes.
3. Compute the SHA-256 digest of the bytes.
4. Format as 64 lowercase hexadecimal characters (bare hex digest, no `sha256:` prefix).

This allows an auditor with access to the original content to verify
provenance by recomputing the hash, without the receipt itself containing
the sensitive data.

#### 2.11.2 Redacted Fields Tracking

When one or more redaction markers are applied, the receipt MUST include
a `redacted_fields` array at the top level:

```json
{
  "redacted_fields": ["inputs.context", "outputs.response"]
}
```

Each element is a dot-separated JSON path identifying a field that was
replaced with a redaction marker. The paths use the form
`{top-level-key}.{nested-key}` (e.g., `inputs.context`,
`outputs.response`).

The `redacted_fields` array is present only when PII redaction is
enabled and at least one field was actually redacted. When no fields
are redacted, the `redacted_fields` key MUST NOT be present (or MAY
be null).

#### 2.11.3 Hash and Fingerprint Recomputation

After replacing field values with redaction markers, implementations
MUST recompute:

1. `context_hash` -- SHA-256 of Sanna Canonical JSON of the (now
   marker-bearing) `inputs` object.
2. `output_hash` -- SHA-256 of Sanna Canonical JSON of the (now
   marker-bearing) `outputs` object.
3. `receipt_fingerprint` and `full_fingerprint` -- recomputed from
   the updated `context_hash` and `output_hash` using the cv-appropriate
   fingerprint formula (Section 4.1); 20-field at cv=9, 16-field at cv=8.

The receipt signature (if applied) MUST be computed AFTER redaction
markers and hash recomputation are complete.

#### 2.11.4 Pre-existing Marker Injection Guard

If an input value is already a dict with `"__redacted__": true`, this
is treated as suspicious -- an attacker may have pre-populated a fake
redaction marker in the tool call arguments. Implementations MUST
handle this by:

1. Serializing the entire dict to a JSON string using
   `json.dumps(value, sort_keys=True)`. Cross-language implementations
   MUST replicate Python's default serialization with separators
   `(', ', ': ')` -- i.e., one space after each comma and one space
   after each colon.
2. Applying a fresh redaction marker to the serialized JSON string.

This prevents an attacker from injecting a crafted `original_hash`
that would appear to match some other content. The double-redaction
ensures that the marker in the persisted receipt is always generated
by the gateway, never by the agent or upstream client.

#### 2.11.5 File Naming Convention

When redaction is enabled:

- The receipt is written to disk with a `.redacted.json` suffix
  (e.g., `2026-02-17T12_00_00_gw-abc123.redacted.json`).
- No unredacted copy is persisted to disk. The unredacted receipt
  exists only in memory during the request lifecycle.
- The `.redacted.json` suffix signals to downstream systems (log
  aggregators, compliance tools) that the receipt contains markers
  in place of original content.

When redaction is disabled, receipts are persisted with the standard
`.json` suffix and no markers are applied.

### 2.12 Parent Receipts (Receipt Chaining)

The `parent_receipts` field enables receipt chaining for multi-step
workflows. When an agent action depends on the output of a previous
governed action, the new receipt links back to the parent receipt(s)
via their full fingerprints.

| Field | Type | Description |
|-------|------|-------------|
| `parent_receipts` | array of strings, or null | Each element is a `full_fingerprint` (64-hex SHA-256) from a parent receipt |

**Rules:**

- Each element MUST match the pattern `^[a-f0-9]{64}$`.
- The array MAY be empty (no parents), but an empty array is distinct
  from null/absent for canonicalization purposes. An empty array
  `[]` hashes to `hash_obj([])`, while null/absent produces
  `EMPTY_HASH`.
- `parent_receipts` **participates in fingerprint computation**
  (see Section 4.1, field 13).
- When `parent_receipts` is null or absent, `EMPTY_HASH` is used
  as the fingerprint component, consistent with other absent-field
  handling.

**Invocation anomaly binding (v1.5+, normative):** When `event_type`
is `invocation_anomaly` (or a surface variant `cli_invocation_anomaly`
/ `api_invocation_anomaly`), the receipt MUST have non-empty
`parent_receipts` containing the `full_fingerprint` of the active
`session_manifest` receipt. This binding lets verifiers reconstruct
the relationship between attempted enumeration and the manifest that
suppressed the tool. Verifiers MUST reject anomaly receipts with no
`parent_receipts` or with `parent_receipts` that do not resolve
(within the verified set) to a `session_manifest` receipt with the
attempted tool name in `tools_suppressed`.

### 2.13 Workflow ID

The `workflow_id` field groups related receipts into a logical
workflow. It is an opaque string assigned by the caller or gateway.

| Field | Type | Description |
|-------|------|-------------|
| `workflow_id` | string or null | Opaque workflow identifier |

**Rules:**

- No format constraint beyond being a non-empty string when present.
  UUIDs, URNs, and human-readable identifiers are all valid.
- `workflow_id` **participates in fingerprint computation** (see
  Section 4.1, field 14). The fingerprint component is the SHA-256
  of the UTF-8 encoded `workflow_id` string.
- When `workflow_id` is null or absent, `EMPTY_HASH` is used as
  the fingerprint component.
- Cloud uses `workflow_id` to query and visualize receipt chains
  via the `/v1/receipts/chain/{workflow_id}` endpoint.

### 2.14 Content Mode (Metadata)

The `content_mode` and `content_mode_source` fields declare how
receipt content should be handled by downstream systems (e.g.,
Sanna Cloud). These are **metadata fields** that do NOT participate
in fingerprint computation.

| Field | Type | Description |
|-------|------|-------------|
| `content_mode` | string or null | `"full"`, `"redacted"`, or `"hashes_only"` |
| `content_mode_source` | string or null | `"local_config"`, `"cloud_tenant"`, or `"override"` |

**Rules:**

- `content_mode` is set by the gateway from local configuration
  or Cloud tenant settings. It declares whether the receipt carries
  full content, redacted content (with markers), or hash-only
  content (inputs/outputs stripped, only content hashes retained).
- `content_mode_source` identifies who set the content_mode value.
  It MUST be absent when `content_mode` is absent.
- Both fields are absent in library-mode receipts (non-gateway).
  When Cloud receives a receipt without `content_mode`, it infers
  `"full"`.
- **These fields do NOT participate in fingerprint computation.**
  The same agent action MUST produce the same fingerprint regardless
  of Cloud configuration. Including content_mode in the fingerprint
  would break verification when Cloud settings change.

**Content mode and the com.sanna.manifest extension (v1.5+, normative):**
The redaction rules below apply to tool names and patterns inside
`extensions["com.sanna.manifest"]`. Per-content_mode rules:

- `content_mode = "full"` (or absent): no transformation. Tool names,
  patterns, and `suppression_reasons` keys remain cleartext.

- `content_mode = "redacted"`: every entry in `tools_delivered`,
  `tools_suppressed`, `patterns_delivered`, `patterns_suppressed` MUST
  be the literal string `"<redacted>"`. The `suppression_reasons` field
  MUST be ABSENT from each surface sub-object. A new field
  `aggregate_suppression_reasons: list[str]` MUST be present in each
  surface sub-object that has suppressed entries; each list entry is a
  reason from the suppression_reason enum (Section 2.21), aligned by
  index with the corresponding suppressed list (i.e., index `i` of
  `aggregate_suppression_reasons` is the reason for the suppressed entry
  at index `i`, after sorting per Section 2.20.3). `rule_id` and the
  reason ENUM VALUES themselves remain visible; per-tool/per-pattern
  mapping is intentionally dropped to prevent information leak via dict
  keys.

- `content_mode = "hashes_only"`: every entry in `tools_delivered`,
  `tools_suppressed`, `patterns_delivered`, `patterns_suppressed` MUST
  be the lowercase 64-hex SHA-256 of the cleartext value, computed via
  the canonical `hash_text` helper (Section 3.1). `suppression_reasons`
  keys MUST be the same SHA-256 hex values; values remain cleartext
  reason enum strings. Hashes are unique per cleartext name so dict
  structure is preserved without information loss.

The fingerprint is computed over the redacted/hashed content; signature
verification proceeds normally regardless of `content_mode`. Verifiers
MUST accept `"<redacted>"` markers, hex-string capability entries, and
the `aggregate_suppression_reasons` shape transitions when
`content_mode` is set; cryptographic integrity (fingerprint + signature)
is the conformance test, not visible-content presence.

### 2.15 Governance Surface Metadata

Two optional metadata fields identify the execution surface and enforcement outcome for a receipt.

#### 2.15.1 event_type

Identifies the governance event. The prefix indicates the execution surface. Unprefixed values are MCP (gateway) surface events, consistent with GCD Layer 4 (Enforcement) event types.

| Value | Surface | Meaning |
|-------|---------|---------|
| `invocation_allowed` | MCP | Tool invocation permitted |
| `invocation_halted` | MCP | Tool invocation blocked |
| `invocation_escalated` | MCP | Tool invocation escalated for approval |
| `cli_invocation_allowed` | CLI | Subprocess invocation permitted |
| `cli_invocation_halted` | CLI | Subprocess invocation blocked |
| `cli_invocation_escalated` | CLI | Subprocess invocation escalated |
| `api_invocation_allowed` | API | HTTP request permitted |
| `api_invocation_halted` | API | HTTP request blocked |
| `api_invocation_escalated` | API | HTTP request escalated |
| `session_manifest` | session-init | Session-initialization capability surface receipt; describes delivered/suppressed capabilities |
| `invocation_anomaly` | MCP | Agent attempted invocation of a non-delivered tool (anti-enumeration signal) |
| `invocation_modified` | MCP | Tool invocation permitted with parameter transformation applied (Agentic Action Risk Management (AARM) MODIFY) |
| `invocation_deferred` | MCP | Tool invocation deferred pending additional context (AARM DEFER) |
| `cli_invocation_anomaly` | CLI | Agent attempted invocation of a non-delivered CLI pattern (only when authority_boundaries.anomaly_tracking.cli is true) |
| `cli_invocation_modified` | CLI | Subprocess invocation permitted with argument transformation |
| `cli_invocation_deferred` | CLI | Subprocess invocation deferred |
| `api_invocation_anomaly` | API | Agent attempted invocation of a non-delivered HTTP pattern (only when authority_boundaries.anomaly_tracking.http is true) |
| `api_invocation_modified` | API | HTTP request permitted with parameter transformation |
| `api_invocation_deferred` | API | HTTP request deferred |

**Anomaly tracking opt-in (normative, v1.5+):**

`cli_invocation_anomaly` and `api_invocation_anomaly` receipts are emitted
ONLY when the constitution's `authority_boundaries.anomaly_tracking`
field enables the respective surface:

```yaml
authority_boundaries:
  anomaly_tracking:
    cli: true    # enables cli_invocation_anomaly emission
    http: true   # enables api_invocation_anomaly emission
```

When `anomaly_tracking` is absent or the surface flag is false (the
default), the interceptor suppresses commands/endpoints per the
`session_manifest` but does NOT emit anomaly receipts for blocked
attempts. The MCP gateway always emits `invocation_anomaly` regardless
of this field (MCP anomaly tracking is unconditional).

The `anomaly_tracking` field participates in constitution hashing ONLY
when non-default (at least one surface is true). Constitutions without
`anomaly_tracking` or with both surfaces false hash identically to
constitutions created before this field existed. No re-signing required.

The `event_type` field is OPTIONAL. Receipts generated by the library middleware (non-gateway, non-interceptor) MAY omit this field. When present, it MUST be one of the enumerated values.

`event_type` does NOT participate in fingerprint computation.

**GCD alignment:** The unprefixed event types (`invocation_allowed`,
`invocation_halted`, `invocation_escalated`) correspond directly to
GCD Layer 4 (Enforcement) event types defined in the GCD specification.
The new event types `session_manifest`, `invocation_anomaly`,
`invocation_modified`, `invocation_deferred`, and their CLI/API surface
variants are now active in v1.5 and MUST be used as specified in this
section. The previous "reserved for GCD Phase 4" restriction on
`invocation_anomaly` is lifted; it is now a required emission for
anti-enumeration governance.

GCD Layer 3 (Composition) event types (`capability_delivered`,
`capability_suppressed`, `capability_withdrawn`, `composition_changed`)
and Layer 1-2 event types (`identity_verified`, `entitlement_granted`,
`entitlement_denied`, `entitlement_revoked`) remain reserved for future
protocol versions and MUST NOT be used in the `event_type` field.

**Cross-field rules (normative, v1.5+):**

- If `extensions["com.sanna.manifest"]` is present, `event_type` MUST
  be `session_manifest`.
- Receipts with `event_type` of `invocation_modified` (or surface
  variants `cli_invocation_modified` / `api_invocation_modified`) MUST
  include the MODIFY recording fields specified in Section 2.7 inside
  `authority_decisions[i]` for the modified decision.

#### 2.15.2 context_limitation

Documents what the governance boundary can observe about the action lifecycle. This is critical for verifiers: the value determines how `input_hash` and `action_hash` should be interpreted.

| Value | Meaning |
|-------|---------|
| `gateway_boundary` | MCP gateway. Cannot observe downstream tool execution. `action_hash == input_hash`. |
| `cli_execution` | CLI interceptor. Observes full subprocess lifecycle. `action_hash` computed from execution output. |
| `cli_no_justification` | CLI interceptor, no justification provided. `reasoning_hash` is SHA-256 of empty string. |
| `api_execution` | HTTP interceptor. Observes full request/response lifecycle. `action_hash` computed from response. |
| `api_no_justification` | HTTP interceptor, no justification provided. `reasoning_hash` is SHA-256 of empty string. |

`context_limitation` does NOT participate in fingerprint computation.

When `context_limitation` is absent or null, verifiers SHOULD NOT make assumptions about what the governance boundary observed.

### 2.16 Enforcement Surface and Invariants Scope (v1.3+)

Two new **required** fields introduced in v1.3 make receipts self-describing about what governance actually ran. Together they eliminate the ambiguity that allowed interceptor receipts to claim `status="PASS"` with `checks_passed=5` by running C1-C5 trivially against empty context -- indistinguishable on the wire from a genuine middleware receipt. Both fields participate in fingerprint computation (fields 15 and 16 at `checks_version="8"`).

#### 2.16.1 enforcement_surface

**REQUIRED at v1.3+.** Identifies which governance surface produced this receipt. Verifiers MUST reject receipts without this field.

| Field | Type | Enum |
|-------|------|------|
| `enforcement_surface` | string | `"middleware"` \| `"gateway"` \| `"cli_interceptor"` \| `"http_interceptor"` \| `"mixed"` |

| Value | Meaning |
|-------|---------|
| `middleware` | SDK middleware (`@sanna_observe` / `sannaObserve`). Full reasoning context available. C1-C5 invariants run against actual inputs and outputs. |
| `gateway` | MCP enforcement proxy (`sanna-gateway`). Observes tool calls at boundary; limited reasoning context. Authority decisions available; full reasoning trace may be absent. |
| `cli_interceptor` | Subprocess patching (`patch_subprocess` / `patchChildProcess`). Observes binary name and argv only; no reasoning trace available. |
| `http_interceptor` | Fetch/HTTP patching (`patch_http` / `patchFetch`). Observes method and URL only; no reasoning trace available. |
| `mixed` | Cross-surface receipt covering MCP + CLI + HTTP from a single emission point. Used when a `session_manifest` spans multiple surfaces in one receipt. Verifiers MUST reject `mixed` receipts whose `extensions["com.sanna.manifest"].surfaces` has fewer than 2 sub-objects. |

Participates in fingerprint computation as `enforcement_surface_hash = hash_text(enforcement_surface, 64)` (field 15). `EMPTY_HASH` indicates a malformed v1.3 receipt.

#### 2.16.2 invariants_scope

**REQUIRED at v1.3+.** Identifies which invariants actually ran during receipt generation. Verifiers MUST reject receipts without this field.

| Field | Type | Enum |
|-------|------|------|
| `invariants_scope` | string | `"full"` \| `"authority_only"` \| `"limited"` \| `"none"` |

| Value | Meaning |
|-------|---------|
| `full` | All invariants configured in the constitution ran (C1-C5 + custom invariants + LLM evaluators if configured). |
| `authority_only` | Only authority-boundary decisions were evaluated; custom invariants and C1-C5 did NOT execute. Typical for interceptor surfaces where no reasoning context is available. |
| `limited` | A defined subset of invariants ran. The `extensions` object SHOULD describe the subset. |
| `none` | No invariants ran; receipt is a pure authority-decision record. |

Participates in fingerprint computation as `invariants_scope_hash = hash_text(invariants_scope, 64)` (field 16). `EMPTY_HASH` indicates a malformed v1.3 receipt.

#### 2.16.3 Status Derivation for Surfaces Without Full Invariant Context

When a governance surface produces a receipt without running C1-C5 (because the surface lacks the context required for those checks to be meaningful), `status` MUST be derived from `enforcement.action` according to the following normative mapping:

| `enforcement.action` | Required `status` |
|---------------------|------------------|
| `halted` | `FAIL` |
| `warned` | `WARN` |
| `allowed` | `PASS` |
| `escalated` | `WARN` |

**Rationale for `escalated -> WARN`:** An escalated action is flagged-not-greenlit; the action has been deferred pending human approval. The approval itself is a downstream receipt. Reporting `PASS` would imply governance permitted the action, which is false until approval lands. `WARN` accurately represents the unresolved state.

This mapping applies when `invariants_scope` is `"authority_only"` or `"none"`. When `invariants_scope` is `"full"` or `"limited"`, `status` is derived from check results per Section 2.4 as normal.

**Status derivation for session_manifest receipts (v1.5+, normative):**
When `event_type` is `session_manifest`, the receipt MUST have
`invariants_scope = none` AND the `enforcement` field MUST be absent
(or null). `status` MUST be `PASS` when manifest generation succeeded,
or `FAIL` when the receipt was emitted as a fail-closed record under
enforce-mode failure. Verifiers MUST reject `session_manifest` receipts
that violate any of these constraints.

**Status for invocation_modified and invocation_deferred (v1.5+, normative):**
`invocation_modified` MUST have `enforcement.action = allowed` and
`status = PASS` (the action was permitted, with transformation).
`invocation_deferred` MUST have `enforcement.action = escalated` and
`status = WARN` (the action was deferred for context, equivalent to
soft-halt pending more information).

**Status for invocation_anomaly (v1.5+, normative):**
`invocation_anomaly` receipts MUST have `enforcement.action = halted`
and `status = FAIL` (the action was blocked-by-absence). The
distinguishing field from `invocation_halted` is `event_type`, not
`status`.

#### 2.16.4 Architectural Asymmetry Note (Non-Normative)

The two SDK implementations invoke invariant checks differently:

- **Python SDK:** `generate_receipt()` invokes C1-C5 by default. Surfaces without reasoning context MUST pass `skip_default_checks=True` to suppress C1-C5 execution. When `skip_default_checks=True`, the SDK uses the `enforcement.action` -> `status` mapping above.
- **TypeScript SDK:** `generateReceipt()` does not invoke C1-C5 automatically. The caller invokes `runCoherenceChecks()` separately and passes results in via the `checks` parameter. When no checks are passed, the status derivation mapping applies.

Both paths produce spec-compliant v1.4 receipts. The difference is invocation style, not semantics.

### 2.17 Tool Identity Field (v1.4+)

#### 2.17.1 tool_name

**REQUIRED at v1.4+ (checks_version >= 9).** Identifies which SDK or implementation emitted this receipt. Separates SDK identity from SDK version -- `tool_version` carries the bare semver (e.g., `"1.4.0"`); `tool_name` carries the canonical SDK identifier.

| Field | Type | Enum |
|-------|------|------|
| `tool_name` | string | `"sanna"` \| `"sanna-ts"` |

| Value | Meaning |
|-------|---------|
| `"sanna"` | Python reference SDK (`sanna` package on PyPI). |
| `"sanna-ts"` | TypeScript reference SDK (`@sanna-ai/core` package on npm). |

Participates in fingerprint computation as `tool_name_hash = hash_text(tool_name, 64)` (field 17). `EMPTY_HASH` indicates a malformed v1.4 receipt.

**Registered values extensible via spec PR.** Third-party SDK implementers who wish to use a `tool_name` value not listed above MUST submit a pull request to `sanna-protocol` adding the value to the enum in `schemas/receipt.schema.json` and to this section. Third-party implementations MUST NOT use unregistered values -- doing so causes receipts to fail schema validation and undermines cross-implementation interoperability.

**Example (informative):** A Go SDK implementation would register `"sanna-go"` via spec PR before emitting receipts with that value. Until registered, `tool_name: "sanna-go"` fails schema validation.

**Design rationale:** Prior to v1.4, `tool_version` was the only SDK identity signal -- an unqualified semver like `"1.3.0"`. This coupled identity and version: a verifier trying to select verification logic based on SDK identity had to infer it from context. `tool_name` makes identity explicit and allows verifiers to dispatch on both SDK identity and version independently.

### 2.18 Agent Model Fields (v1.4+)

Three new **optional** fields capture the LLM model the agent was running on when the receipt was generated. These fields address an audit-metadata gap: receipts have never captured model identity, yet model behavior is governance-relevant (different models may have different failure modes, and receipts from a compromised or retracted model version warrant heightened scrutiny).

#### 2.18.1 agent_model

| Field | Type | Optional |
|-------|------|---------|
| `agent_model` | string or null | Yes (optional at cv >= 9) |

Canonical identifier of the LLM model (e.g., `"claude-opus-4-7"`, `"gpt-5-4"`, `"gemini-2.5-pro"`). Implementations SHOULD use the provider's canonical model identifier string.

Participates in fingerprint computation as `agent_model_hash = hash_text(agent_model, 64)`, or `EMPTY_HASH` if null or absent (field 18).

#### 2.18.2 agent_model_provider

| Field | Type | Optional |
|-------|------|---------|
| `agent_model_provider` | string or null | Yes (optional at cv >= 9) |

Provider of the agent model (e.g., `"anthropic"`, `"openai"`, `"google"`). SHOULD use the provider's canonical lowercase identifier.

Participates in fingerprint computation as `agent_model_provider_hash = hash_text(agent_model_provider, 64)`, or `EMPTY_HASH` if null or absent (field 19).

#### 2.18.3 agent_model_version

| Field | Type | Optional |
|-------|------|---------|
| `agent_model_version` | string or null | Yes (optional at cv >= 9) |

Revision or snapshot identifier of the agent model, for providers that expose one (e.g., OpenAI date-suffixed model strings like `"2026-04-15"`). SHOULD be absent when the provider does not expose a distinct version string beyond the model identifier in `agent_model`.

Participates in fingerprint computation as `agent_model_version_hash = hash_text(agent_model_version, 64)`, or `EMPTY_HASH` if null or absent (field 20).

#### 2.18.4 Opt-Out Semantics (Normative)

The `agent_model`, `agent_model_provider`, and `agent_model_version` fields support tri-valued opt-out semantics:

| JSON representation | Meaning |
|--------------------|---------|
| Field absent (key not present) | Not captured -- the generator did not supply this information (e.g., legacy receipt, generator before v1.4, or generator without model access) |
| `"field": null` | Explicit opt-out -- the generator had access to the information but the operator or user chose not to disclose the model identity in this receipt |
| `"field": "some-string"` | Captured and disclosed |

**Normative rules for aggregators and verifiers:**

1. Aggregators MUST NOT conflate absent with null. A receipt with `agent_model` absent is categorically different from one with `"agent_model": null`. The former comes from a generator that did not supply model identity (possibly a pre-v1.4 SDK); the latter is an active governance decision to withhold model identity.

2. Aggregators that provide model-based filtering or analytics MUST document how they handle each of the three states for each `agent_model*` field.

3. Verifiers MUST NOT reject receipts with null `agent_model*` fields. Null is a valid and explicitly supported value.

**Fingerprint layer vs. JSON layer:** For fingerprint computation (fields 18-20), both null and absent produce `EMPTY_HASH`. The fingerprint does not preserve the absent/null distinction -- it captures only whether a string value was present and what that value was. The absent/null distinction is preserved at the JSON layer only. This is intentional: the fingerprint captures content-affecting facts (what model produced this receipt), not metadata-layer disclosure decisions (whether the operator disclosed the model). Two receipts -- one with `agent_model: null` and one without the `agent_model` key -- produce identical fingerprints for fields 18-20.

**Example (normative, absent vs null):**

Receipt A (absent -- not captured):
```json
{
  "tool_name": "sanna",
  "checks_version": "9"
  // agent_model key not present
}
```

Receipt B (null -- explicit opt-out):
```json
{
  "tool_name": "sanna",
  "checks_version": "9",
  "agent_model": null
}
```

These two receipts produce different JSON bytes (Receipt B has the `agent_model` key; Receipt A does not). However, both produce `EMPTY_HASH` for fingerprint field 18. A verifier comparing fingerprints cannot distinguish them. A verifier or aggregator reading the JSON CAN distinguish them -- and MUST treat them differently per rule 1 above.

### 2.19 Agent Identity (v1.5+, cv=10+)

The `agent_identity` field binds the receipt to the identity layers
required for AARM R6 conformance: agent session, human principal,
service account, and role/privilege scope.

| Field | Type | Required at cv=10 |
|-------|------|-------------------|
| `agent_identity` | object | YES |

**Subfields:**

| Subfield | Type | Required | Description |
|----------|------|----------|-------------|
| `agent_session_id` | string | YES | Opaque identifier for the agent's active session. Stable for the duration of one governed session. |
| `human_principal` | object or null | NO | The user/principal identity the agent acts on behalf of. |
| `human_principal.subject` | string | -- | Subject identifier (email, OIDC sub claim, or organization-scoped user id). |
| `human_principal.provider` | string | -- | Identity provider ("okta", "google_workspace", "azure_ad", "local"). |
| `human_principal.verified` | boolean | -- | Whether the gateway verified the principal claim against the provider. |
| `service_account` | object or null | NO | Service account identity separate from agent identity. |
| `service_account.id` | string | -- | Service account identifier. |
| `service_account.provider` | string | -- | IAM provider ("aws_iam", "gcp_iam", "azure_managed_identity"). |
| `role` | string or null | NO | Role assigned to the agent for this session. |
| `privilege_scope` | array of strings or null | NO | Explicit privileges granted to the agent for this session (e.g., ["read:invoices", "write:tickets"]). |

The `agent_identity` field MUST be present at `checks_version` = `"10"`.
At earlier checks_versions, the field MUST be absent (legacy receipts
were emitted before the field existed).

Participates in fingerprint computation as
`agent_identity_hash = hash_obj(agent_identity)` at field 21. cv=9
receipts use the 20-field fingerprint formula; cv=10 receipts use the
21-field formula. Both are valid; verifiers dispatch based on
`checks_version`.

Optional subfields support deployments without each layer: pure service
account scenarios omit `human_principal`; non-IAM scenarios omit
`service_account`; deployments without explicit RBAC omit `role` and
`privilege_scope`.

### 2.20 The com.sanna.manifest Extension Namespace (v1.5+)

Receipts with `event_type` = `session_manifest` carry the manifest
data inside the `extensions["com.sanna.manifest"]` object. This
section reserves the namespace and specifies its shape.

#### 2.20.1 Key naming convention

All keys inside `extensions["com.sanna.manifest"]` MUST use snake_case.
Verifiers MUST reject receipts whose extension contains camelCase or
other-cased keys. This convention matches the rest of Sanna's receipt
JSON shape.

#### 2.20.2 Required shape

```yaml
extensions:
  com.sanna.manifest:
    version: "0.1"
    composition_basis: "static"  # Phase 1; "dynamic" reserved for Phase 2
    surfaces:
      mcp:                       # optional; present when MCP surface initialized
        tools_delivered: [...]
        tools_suppressed: [...]
        suppression_reasons: {tool_name: reason_enum_value}
      cli:                       # optional; present when CLI interceptor initialized
        patterns_delivered: [...]
        patterns_suppressed: [...]
        suppression_reasons: {pattern: reason_enum_value}
        mode: "strict"
      http:                      # optional; present when HTTP interceptor initialized
        patterns_delivered: [...]
        patterns_suppressed: [...]
        suppression_reasons: {pattern: reason_enum_value}
        mode: "strict"
```

**`aggregate_suppression_reasons` (v1.5+, optional, REQUIRED only when
`content_mode=redacted`):** A list of reason enum values aligned by index
with the corresponding suppressed list (`tools_suppressed` for the mcp
surface; `patterns_suppressed` for cli/http surfaces). Used in place of
`suppression_reasons` under `content_mode=redacted` because the dict-key
form would either leak cleartext tool names (defeating redaction) or
collapse to a single key (losing per-suppression cardinality + reason
mapping). Each list entry MUST be a value from the suppression_reason
enum (Section 2.21). When `content_mode` is `full`, `hashes_only`, or
absent, this field MUST be absent and `suppression_reasons` carries the
mapping.

See Section 2.14 for full per-`content_mode` rules.

#### 2.20.3 Determinism

Delivered and suppressed lists MUST be sorted alphabetically by tool/
pattern name (ties broken by rule_id). `suppression_reasons` keys MUST
match the names in the suppressed lists exactly. No tool/pattern may
appear in both delivered and suppressed for the same surface.

When `enforcement_surface` is `mixed`, the `surfaces` object MUST
contain two or more sub-objects (mcp + cli, mcp + http, cli + http,
or all three).

#### 2.20.4 CLI rule selectors (clarification)

This section records the convention the reference SDK 1.6 writers use
to meet the existing Section 2.20.3 requirement that no entry appears in
both cli lists. It adds no reader requirement and no verifier check.

Each entry of the cli surface's `patterns_delivered` and
`patterns_suppressed`, and each cli `suppression_reasons` key, is a
*selector* for rules in `cli_permissions.commands`. A rule is listed by
its own authority. `cannot_execute` is suppressed (reason
`cannot_execute`). `must_escalate` is suppressed (reason
`escalation_suppressed`) when `escalation_visibility` is `suppressed`.
Every other rule is delivered.

A name is *spelled* when it consists only of the unreserved ASCII
characters `A`-`Z`, `a`-`z`, `0`-`9`, `-`, `.`, `_`, `~`. The selector
of the rule at 0-based position `i` with executable `b` is:

- `b` (the bare executable), when `b` is spelled and every rule naming
  `b` has the same listing and reason. Those rules deliberately share
  the one token, which is listed once;
- otherwise, when `b` is spelled: `b` + `"/"` + `i` in decimal without
  leading zeros (for example `echo/1`);
- otherwise (any other name, including every non-ASCII name, even when
  a single rule names it): the index-only token `"/"` + `i` (for
  example `/1`).

A selector appears at most once per list. Rule `id`, `argv_pattern` and
runtime arguments are not part of a selector, so repeated or missing ids
cannot make two rules share one. Every qualified selector ends in its
own rule's unique position, so no two are equal. Schema-valid `binary`
values cannot contain `/` (`constitution.schema.json`), so a bare
selector never contains `/` and a qualified selector always does. No
literal executable name can equal a qualified selector. The reference
writers also qualify, index-only, a name containing `/` that reaches
them without validation.

Every selector the reference writers emit, bare or qualified, is
therefore ASCII and unchanged by Section 2.14 text canonicalization
(NFC, line endings, whitespace). Code point order and UTF-16 code unit
order sort them identically, and under `hashes_only` distinct selectors
hash to distinct values. A non-ASCII label, bare or spelled out, would
not have these properties: U+10000 beside U+E001 sorts differently in
the two orders (see Section 3.1.1), and U+00E9 beside U+0065 U+0301
canonicalizes to one hashed value, so an allowed and a denied rule
would collide under `hashes_only`. Bare spelled selectors are the
historical tokens and keep their spelling.

List membership describes declared policy rules. It is not a standalone
permission over every argument list of an executable. Rules are evaluated
in declaration order and the first match wins (Section 6.6), so a listed
rule can be shadowed by an earlier one. An invocation matching no rule
gets the `cli_permissions.mode` default, whatever list its executable's
bare selector is in.

The reference SDKs emit a `cli_invocation_anomaly` (Section 2.22) only in
enforce mode, only with `anomaly_tracking.cli` enabled, only after the
session manifest was generated and stored, and only when the blocked
invocation's first-matching rule is suppressed. Its `attempted_command`
is that rule's selector, treated per Section 2.22.5, so under
`hashes_only` it equals the hashed manifest entry. A halt from the mode
default, a CLI invariant or script inspection is not an anomaly. The two
SDKs differ on a `must_escalate` rule listed as suppressed
(`escalation_visibility: suppressed`). The Python SDK still raises its
escalation (`PermissionError`) with a `cli_invocation_escalated` receipt
and emits no anomaly. The TypeScript SDK blocks the invocation and emits a
`cli_invocation_anomaly` naming that rule's selector. With
`escalation_visibility: visible`, both emit `cli_invocation_escalated`.

Readers are unchanged. Historical manifests that use bare executables
stay valid. A token in both lists still fails Section 2.20.3.
Cross-SDK vectors: `fixtures/cli-rule-selector-vectors.json`.

### 2.21 Suppression Reason Enum (v1.5+)

Values for `suppression_reasons[name]` inside the `com.sanna.manifest`
extension. Stable; verifier rejects unknown values (warns, does not
fail, on unknown -- it is the documented fallback).

| Value | Meaning |
|-------|---------|
| `cannot_execute` | Constitution explicitly denies the capability |
| `policy_denied` | Per-tool policy override denies |
| `escalation_suppressed` | Tool requires escalation AND constitution sets `escalation_visibility=suppressed` |
| `server_default_denied` | Capability outside any allowlist; default-deny applied |
| `constitution_invalid` | Constitution failed to load; fail-closed empty surface |
| `content_mode_redacted` | Suppression reason itself redacted under content_mode (capability is suppressed; reason private) |
| `unknown` | Fallback when suppression occurred but reason cannot be determined; verifier emits warning, not error |

---

### 2.22 The com.sanna.anomaly Extension Namespace (v1.5+)

Receipts with `event_type` in the set {`invocation_anomaly`,
`cli_invocation_anomaly`, `api_invocation_anomaly`} carry anomaly
signal data inside the `extensions["com.sanna.anomaly"]` object. This
section reserves the namespace and specifies its shape.

#### 2.22.1 Key naming convention

All keys inside `extensions["com.sanna.anomaly"]` MUST use snake_case.
This matches the convention established in Section 2.20.1 for
`com.sanna.manifest`.

#### 2.22.2 Required shape

When `event_type` is one of the anomaly variants, `extensions` MUST
contain a `com.sanna.anomaly` object with the following fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `attempted_tool` | string | YES (when event_type=invocation_anomaly) | The MCP tool name the agent attempted to invoke |
| `attempted_command` | string | YES (when event_type=cli_invocation_anomaly) | The CLI rule selector (Section 2.20.4) of the suppressed rule the invocation matched |
| `attempted_endpoint` | string | YES (when event_type=api_invocation_anomaly) | The HTTP endpoint pattern the agent attempted to invoke |
| `suppression_basis` | string | YES | How the suppression was determined. Stable enum (Section 2.22.3) |

Exactly ONE of `attempted_tool`, `attempted_command`, or
`attempted_endpoint` MUST be present, matching the surface variant of
the `event_type`. Verifiers MUST reject anomaly receipts where the
field name does not match the event_type surface.

#### 2.22.3 suppression_basis enum

| Value | Meaning |
|-------|---------|
| `session_manifest` | The attempted capability was found in the active session_manifest's suppressed list for the matching surface |
| `policy_override` | A per-tool policy override denied the capability (not present in constitution's cannot_execute, but denied by runtime config) |
| `constitution_invalid` | Constitution failed to load; all invocations suppressed by fail-closed behavior |

The `suppression_basis` enum is extensible; verifiers MUST accept
unknown values with an informational warning (not error), matching the
`unknown` fallback posture of Section 2.21.

#### 2.22.4 Relationship to parent_receipts

Per Section 2.12, anomaly receipts MUST have non-empty `parent_receipts`
containing the `full_fingerprint` of the active session_manifest receipt
for the matching surface. The `com.sanna.anomaly` extension provides the
signal content (what was attempted); the `parent_receipts` chain provides
the cryptographic binding to the manifest that declared the suppression.

#### 2.22.5 content_mode interaction

When `content_mode` is `redacted`, the `attempted_tool` /
`attempted_command` / `attempted_endpoint` value MUST be replaced with
`<redacted>`. The `suppression_basis` field remains visible (it is
metadata, not capability-identifying). When `content_mode` is
`hashes_only`, the capability name MUST be replaced with its SHA-256
hex string (lowercase). These rules mirror Section 2.14's handling of
tool names in `com.sanna.manifest`.

---

### 2.23 Constitution Status Evidence (v1.5+)

When the SDK halts because of an observed constitution status, the
`enforcement` object SHOULD include the machine-readable categorization
in `halt_reason` and the binding evidence in `constitution_status_evidence`.
These fields turn a generic halt into audit-quality fail-closed evidence
that downstream verifiers (Cloud or operator-side) can correlate to the
known constitution lifecycle.

#### 2.23.1 halt_reason enum

| Value | Meaning |
|-------|---------|
| `constitution_revoked` | The SDK observed the bound constitution version in `revoked` state and halted before executing the governed action. |
| `constitution_status_unavailable` | The SDK could not refresh constitution status within the cache TTL and chose to fail closed rather than act on stale data. |

The `halt_reason` enum is operator-extensible; future spec versions or
operator deployments MAY define additional values. Verifiers MUST
accept unknown values with an informational warning (not error),
matching the `unknown` fallback posture of Section 2.21 and the
`suppression_basis` posture of Section 2.22.3.

#### 2.23.2 constitution_status_evidence shape

When `halt_reason` is in `{constitution_revoked, constitution_status_unavailable}`,
`constitution_status_evidence` MUST be present and contain the
following fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `constitution_policy_hash` | string (SHA-256 hex; 64 lowercase) | YES | Identifies the constitution this halt relates to. MUST equal the receipt's `constitution_ref.policy_hash` (Section 4.6 CFC-C). |
| `version` | string (semver) | YES | The constitution version the SDK observed during the status check. |
| `status_observed` | string enum | YES | Lifecycle status observed: `active`, `superseded`, `revoked`, `draft`, `archived`, `rejected`. Extensible; verifiers MUST accept unknown values with informational warning. |
| `status_checked_at` | string (ISO 8601 date-time) | YES | Server-reported observation time of the status check. |
| `status_etag` | string | YES | Opaque etag the SDK received with the status; allows verifiers to correlate halt evidence to a specific server-side status response. Operators MAY use server-side etag verification for stronger binding (Appendix H). |
| `activated_at` | string (ISO 8601 date-time) | NO (nullable) | When the observed version became active, as known to the status server. Permits time-window-bounded validation by downstream verifiers. |
| `revoked_at` | string (ISO 8601 date-time) | NO (nullable) | When the observed version was revoked, as known to the status server. Permits time-window-bounded validation by downstream verifiers. |

#### 2.23.3 Status freshness rule (constitution_revoked path)

When the SDK emits a halt receipt with `halt_reason="constitution_revoked"`,
the `status_checked_at` value MUST reflect a status observation no older
than 60 seconds at the time the halt receipt is signed. This rule
prevents an SDK from reusing a stale status snapshot to fabricate
fresh-looking halt evidence.

This freshness rule does NOT apply to `halt_reason="constitution_status_unavailable"`,
which is precisely the case where the SDK could not refresh status within
the cache TTL.

#### 2.23.4 Relationship to constitution_ref

`constitution_status_evidence.constitution_policy_hash` MUST equal the
receipt's `constitution_ref.policy_hash` (the SHA-256 hex of the
canonical constitution body the receipt cites). Verifiers MUST reject
receipts where the two values do not match (cross-constitution
halt-evidence laundering prevention). See Section 4.6 CFC-C. This rule
is verifier-side only and cannot be expressed in receipt.schema.json
because JSON Schema cannot express cross-field equality between
sibling objects at different levels of the receipt body.

#### 2.23.5 Relationship to fingerprint and signature

`halt_reason` and `constitution_status_evidence` are NOT in the
fingerprint (see Section 4.1 and Section 4.5 for the inventory of
fields included and excluded). They ARE in signature coverage (Section
5.2): the receipt signature signs the entire receipt body, so both
fields are integrity-protected against post-emission tampering.

The fields are excluded from the fingerprint because the SDK
implementation participating in fingerprint computation has not yet
been bumped to a checks_version that includes them; per the principle
that version numbers MUST mean the implementation actually conforms to
the new semantics, no checks_version bump is appropriate in this spec
revision. A future spec revision MAY include these fields in the
fingerprint at a higher checks_version, coordinated with SDK
implementation.

---

## 3. Canonicalization

Sanna uses a canonical JSON serialization derived from [RFC8785] (JSON
Canonicalization Scheme) for all hash computations. Sanna Canonical
JSON is NOT byte-identical to [RFC8785]; in particular its object key
order differs (Section 3.1.1).

### 3.1 Sanna Canonical JSON

String values MUST be normalized to Unicode NFC form (UAX #15)
at the `hash_text()` boundary -- i.e., immediately before the input
is passed to SHA-256. This is a deliberate design decision: Sanna
normalizes at the hashing boundary, not at ingestion. Callers are
NOT required to NFC-normalize all strings globally; the hashing
functions handle it.

The canonical form is produced by `json.dumps()` with:
- `sort_keys=True` -- keys are sorted by byte-wise comparison of their UTF-8 encoded representations (equivalently, by Unicode code point). This is NOT the [RFC8785] Section 3.2.3 order, which compares UTF-16 code units; see Section 3.1.1
- `separators=(",", ":")` (no whitespace)
- `ensure_ascii=False`

The resulting string is encoded as UTF-8 bytes.

#### 3.1.1 Key Order Differs from RFC 8785 (1.5.0-errata-A)

Earlier text of this section described the UTF-8 byte order as
"consistent with [RFC8785] section 3.2.3". That attribution was wrong
and is corrected here. The ordering rule itself is unchanged.

- Sanna Canonical JSON orders object keys by the UTF-8 bytes of each
  key. [RFC8785] Section 3.2.3 orders keys by their UTF-16 code units.
- The two orders give the same result unless, at the first position
  where two keys differ, one key has a supplementary-plane character
  (U+10000 and above, encoded in UTF-16 as surrogates 0xD800-0xDFFF)
  and the other has a character in U+E000-U+FFFF. Example: UTF-8 order
  puts U+FF71 before U+1F600, but [RFC8785] puts U+1F600 first.
- All protocol-defined field names are ASCII, so for those names the
  two orders are the same. The difference can only appear in object
  keys taken from caller-supplied content, for example `inputs`,
  `outputs`, `extensions`, or tool arguments.
- Because Section 3.1 already requires UTF-8 byte order, a generic
  [RFC8785] library or a sort that compares UTF-16 code units (for
  example the default JavaScript `Array.prototype.sort` on strings) does
  not conform unless it is configured to order keys by UTF-8 bytes.

Compatibility (reader-first): This is a corrected attribution, not a
new rule. The receipt wire format, fingerprint formula (21 fields at
`checks_version` `"10"`), field order, and `checks_version` dispatch
(Section 4.4) are unchanged. Receipts already signed under this rule
keep their original signatures. They MUST NOT be re-canonicalized or
re-signed. Verifiers recompute canonical bytes using the UTF-8 byte
order defined here.

Ordering examples:

- `fixtures/receipt-key-order/utf8-receipt.json` is a signed
  `checks_version` `"10"` receipt, kept byte-for-byte as signed. Its
  `extensions` object contains sibling keys where the two orders
  disagree: supplementary-plane keys (U+10400, U+10000) next to BMP
  Private Use Area keys (U+E000-U+F8FF). Its `receipt_signature`
  (`receipt_sig_v1`) is made with the key in
  `fixtures/receipt-key-order/signer.pub`. It verifies only over
  canonical bytes in UTF-8 key order; [RFC8785] key order yields
  different bytes.
- The vector flagged `rfc8785_key_order_differs` in
  `fixtures/gateway-input-digest-vectors.json` shows the same
  difference for a gateway input digest.
- The `key_ordering` / `unicode_keys` vectors in
  `fixtures/canonicalization-vectors.json` remain valid but do not
  distinguish the two orders.

Implementations MUST NOT HTML-escape characters in JSON strings. For
example, `<` MUST be serialized as `<`, NOT as `\u003c`. Similarly,
`>`, `&`, `'`, and `"` (when inside a JSON string value) MUST appear
as their literal characters, not as Unicode escape sequences. Python's
`json.dumps(ensure_ascii=False)` satisfies this requirement. Go's
`encoding/json` does NOT satisfy this requirement by default -- it
HTML-escapes `<`, `>`, and `&` as `\u003c`, `\u003e`, and `\u0026`.
Go implementations MUST use a custom encoder that disables HTML
escaping (e.g., `encoder.SetEscapeHTML(false)`). Rust's `serde_json`
satisfies this requirement by default.

### 3.2 Number Handling

All floats are rejected. Conforming implementations MUST reject any
JSON value that is a floating-point number in signing and hashing
contexts. Specifically:

- Integer-valued floats (e.g., `1.0`, `71.0`) MUST be converted to
  their integer equivalents (`1`, `71`) before serialization.
- Non-integer floats (e.g., `3.14`, `0.1`) MUST raise an error.
  They MUST NOT be silently rounded or truncated.
- `NaN`, `Infinity`, and `-Infinity` MUST be rejected at parse time.
  Implementations MUST use a safe JSON parser that raises an error
  on these values rather than accepting them as special tokens.

Numeric values in signed receipt fields MUST be integers after
sanitization. The `sanitize_for_signing()` function walks the entire
data structure recursively, converting exact-integer floats to
integers and raising `ValueError` on lossy floats, `NaN`, and
`Infinity`.

**Cross-language note:** Python's `float` type can represent exact
integers (e.g., `71.0`), which `sanitize_for_signing()` converts.
In Go and Rust, JSON numbers are typically parsed as `float64` by
default. Implementations in these languages MUST either parse
numbers as arbitrary-precision (e.g., Go's `json.Number`, Rust's
`serde_json::Number`) or apply the same integer-conversion logic
after parsing.

**Portable writer range (1.5.0-errata-A).** The portable writer range
for JSON integers is:

```text
-(2^53 - 1) <= n <= 2^53 - 1      i.e.  -9007199254740991 .. 9007199254740991
```

This is the contiguous interval of integers that IEEE 754 binary64 (the
TypeScript/JavaScript `number`) is guaranteed to represent exactly and
uniquely: every integer in it round-trips without loss. It is NOT the
set of all integers binary64 can represent exactly. Some larger
magnitudes, such as 2^53 and 2^60, are also exact, but outside the
interval not every integer is, and distinct integers can collapse to
the same value. Python `int` is exact at any magnitude.

What this errata does and does not change:

- **Pre-existing protocol requirements (unchanged).** Numbers in signing
  and hashing contexts follow the rules above, including exact integer
  handling (cross-language note). Version 1.5 sets no integer magnitude
  limit, and this errata adds none.
- **Reference SDK 1.6 writer admission rule.** The coordinated 1.6
  minor releases of the reference SDKs (`sanna`, `sanna-ts`) will
  refuse to sign a new receipt whose canonicalized content has an
  integer outside the range. They fail with an error before signing.
  They do not round, truncate, clamp, or convert the value to a float
  or string. This is SDK behavior, not a protocol requirement for other
  generators.
- **Application portability guidance (non-normative).** Other
  generators can apply the same check so that binary64 readers can
  reproduce their receipts. Applications that need larger magnitudes
  can encode them as JSON strings.
- **Readers and existing receipts (unchanged).** `checks_version` does
  not mark the range and verifiers do not dispatch on it. Verifier
  acceptance is unchanged. Receipts with integers outside the range stay
  valid with their original signatures and MUST NOT be re-canonicalized
  or re-signed. A verifier that parses integers exactly reproduces their
  canonical bytes. One that cannot do so fails because of its parser
  limitation, not because the receipt was tampered with.
- The integer-boundary vectors in `fixtures/canonicalization-vectors.json`,
  including values outside the range, still define canonicalization
  and hashing results. They are not rewritten.

### 3.3 Hash Functions

| Function | Input | Output |
|----------|-------|--------|
| `hash_text(s)` | UTF-8 string | SHA-256 hex, default truncation 64 chars |
| `hash_text(s, truncate=N)` | UTF-8 string | SHA-256 hex, truncated to N chars |
| `hash_obj(obj)` | Any JSON-serializable object | `hash_text(canonical_json_bytes(obj))` |

`hash_text(s)` applies the following normalization steps before hashing:

1. **NFC normalization** -- Unicode NFC (UAX #15).
2. **Line-ending normalization** -- `\r\n` and `\r` are replaced with `\n`.
3. **Trailing whitespace stripping** -- trailing whitespace is removed from each line.
4. **Leading/trailing strip** -- the entire string is stripped of leading and trailing whitespace.
5. **UTF-8 encoding** -- the normalized string is encoded as UTF-8 bytes.
6. **SHA-256** -- the bytes are hashed with SHA-256.

The default truncation length is **64 characters** (full SHA-256 hex).
Use `hash_text(s, truncate=16)` for the short human-readable form.

Full (64-char) hashes: use `hash_text(s, truncate=64)` or
`sha256_hex(data, truncate=64)`.

---

## 4. Fingerprint Construction

The receipt fingerprint is the primary tamper-evidence mechanism.
**All implementations MUST produce identical fingerprints for identical
receipt content.**

### 4.1 Algorithm

The fingerprint is computed from a pipe-delimited string of hash
components:

```python
fingerprint_input = '|'.join([
    correlation_id,              # Field 1  -- literal string
    context_hash,                # Field 2  -- hash_obj(inputs), 64-hex SHA-256
    output_hash,                 # Field 3  -- hash_obj(outputs), 64-hex SHA-256
    CHECKS_VERSION,              # Field 4  -- literal string (currently "9")
    checks_hash,                 # Field 5  -- hash_obj(checks_data), 64-hex SHA-256
    constitution_hash,           # Field 6  -- hash_obj(constitution_ref minus constitution_approval), or EMPTY_HASH
    enforcement_hash,            # Field 7  -- hash_obj(enforcement), or EMPTY_HASH
    coverage_hash,               # Field 8  -- hash_obj(evaluation_coverage), or EMPTY_HASH
    authority_hash,              # Field 9  -- hash_obj(authority_decisions), or EMPTY_HASH
    escalation_hash,             # Field 10 -- hash_obj(escalation_events), or EMPTY_HASH
    trust_hash,                  # Field 11 -- hash_obj(source_trust_evaluations), or EMPTY_HASH
    extensions_hash,             # Field 12 -- hash_obj(extensions), or EMPTY_HASH
    parent_receipts_hash,        # Field 13 -- hash_obj(parent_receipts), or EMPTY_HASH
    workflow_id_hash,            # Field 14 -- hash_text(workflow_id), or EMPTY_HASH
    enforcement_surface_hash,    # Field 15 -- hash_text(enforcement_surface), or EMPTY_HASH (v1.3+)
    invariants_scope_hash,       # Field 16 -- hash_text(invariants_scope), or EMPTY_HASH (v1.3+)
    tool_name_hash,              # Field 17 -- hash_text(tool_name), or EMPTY_HASH (v1.4+)
    agent_model_hash,            # Field 18 -- hash_text(agent_model) or EMPTY_HASH if null/absent (v1.4+)
    agent_model_provider_hash,   # Field 19 -- hash_text(agent_model_provider) or EMPTY_HASH if null/absent (v1.4+)
    agent_model_version_hash,    # Field 20 -- hash_text(agent_model_version) or EMPTY_HASH if null/absent (v1.4+)
    agent_identity_hash,         # Field 21 -- hash_obj(agent_identity) at cv=10; EMPTY_HASH if absent/null (v1.5+)
])
fingerprint = sha256(fingerprint_input)
```

At `checks_version="9"` (v1.4) this is exactly **20 pipe-separated fields**.
At `checks_version="10"` (v1.5) this is exactly **21 pipe-separated fields**.
Verifiers MUST dispatch on `checks_version` to determine field count (see Section 4.4).

| # | Component | Source |
|---|-----------|--------|
| 1 | `correlation_id` | Receipt `correlation_id` field (literal string value). MUST NOT contain the pipe character. |
| 2 | `context_hash` | Receipt `context_hash` field (64-hex SHA-256 of canonical JSON of `inputs` object) |
| 3 | `output_hash` | Receipt `output_hash` field (64-hex SHA-256 of canonical JSON of `outputs` object) |
| 4 | `checks_version` | Receipt `checks_version` field (literal string, e.g. `"10"` or `"9"`; see Section 4.4) |
| 5 | `checks_hash` | `hash_obj()` of checks data array. Each check includes: `check_id`, `passed`, `severity`, `evidence`. When at least one check has a non-null `triggered_by`, every check also includes `triggered_by`, `enforcement_level`, `check_impl`, `replayable` (Section 4.3; explicit-null compatibility in Section 4.3.1). `EMPTY_HASH` if checks array is empty. |
| 6 | `constitution_hash` | `hash_obj()` of `constitution_ref` object with `constitution_approval` key removed. `EMPTY_HASH` if absent/null. |
| 7 | `enforcement_hash` | `hash_obj()` of `enforcement` object. `EMPTY_HASH` if absent/null/empty. |
| 8 | `coverage_hash` | `hash_obj()` of `evaluation_coverage` object. `EMPTY_HASH` if absent/null/empty. |
| 9 | `authority_hash` | `hash_obj()` of `authority_decisions` array. `EMPTY_HASH` if absent/null/empty. |
| 10 | `escalation_hash` | `hash_obj()` of `escalation_events` array. `EMPTY_HASH` if absent/null/empty. |
| 11 | `trust_hash` | `hash_obj()` of `source_trust_evaluations` array. `EMPTY_HASH` if absent/null/empty. |
| 12 | `extensions_hash` | `hash_obj()` of `extensions` object. `EMPTY_HASH` if absent/null/empty. |
| 13 | `parent_receipts_hash` | `hash_obj()` of `parent_receipts` array, or `EMPTY_HASH` if null/absent. Note: `[]` and `null` produce different hashes. |
| 14 | `workflow_id_hash` | `hash_text()` of `workflow_id` string. `EMPTY_HASH` if null/absent. |
| 15 | `enforcement_surface_hash` | `hash_text()` of `enforcement_surface` string. `EMPTY_HASH` if absent/null (but at v1.3+ the field is REQUIRED, so `EMPTY_HASH` indicates a malformed receipt). Added in v1.3. |
| 16 | `invariants_scope_hash` | `hash_text()` of `invariants_scope` string. `EMPTY_HASH` if absent/null (but at v1.3+ the field is REQUIRED). Added in v1.3. |
| 17 | `tool_name_hash` | `hash_text()` of `tool_name` string. `EMPTY_HASH` if absent/null (but at v1.4+ the field is REQUIRED, so `EMPTY_HASH` indicates a malformed receipt). Added in v1.4. |
| 18 | `agent_model_hash` | `hash_text()` of `agent_model` string, or `EMPTY_HASH` if null or absent. Both null and absent produce `EMPTY_HASH` -- the fingerprint does not distinguish opt-out from not-captured (see Section 2.18.4). Added in v1.4. |
| 19 | `agent_model_provider_hash` | `hash_text()` of `agent_model_provider` string, or `EMPTY_HASH` if null or absent. Added in v1.4. |
| 20 | `agent_model_version_hash` | `hash_text()` of `agent_model_version` string, or `EMPTY_HASH` if null or absent. Added in v1.4. |
| 21 | `agent_identity_hash` | `hash_obj(agent_identity)` at cv=10. cv=9 receipts have no field 21; they use the 20-field formula. Added in v1.5. |

`EMPTY_HASH` is the SHA-256 digest of zero bytes, used as sentinel for
absent fields:

```text
EMPTY_HASH = sha256_hex(b"") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

Note: Fields 1 and 4 contribute their literal string values to the
fingerprint formula. All other components contribute 64-character
hexadecimal SHA-256 strings or `EMPTY_HASH`.

**Empty semantics:** For fields 7-12, implementations treat `[]`
(empty array) and `{}` (empty object) as "empty", producing
`EMPTY_HASH`. This matches Python's falsy semantics and the TypeScript
SDK's explicit empty checks. For field 13 (`parent_receipts_hash`),
`null` produces `EMPTY_HASH` but `[]` does NOT -- it is hashed as an
empty array. This distinction is critical for cross-language
consistency.

**v1.1 breaking change:** The fingerprint formula expanded from 12
fields (v1.0) to 14 fields. There is no backward compatibility with
the 12-field formula. All implementations on v1.1+ MUST use the
14-field formula. Existing test vectors and golden receipts have been
regenerated. The `checks_version` constant has been incremented to
`"6"` to indicate the algorithm change.

**v1.2 correction:** The formula documented in v1.1 incorrectly listed
`spec_version`, `tool_version`, `timestamp`, `agent_id` (correlation_id),
`query_hash`, and `status` as fingerprint fields, and omitted
`enforcement_hash`, `coverage_hash`, `authority_hash`, `escalation_hash`,
and `trust_hash`. The reference implementations (sanna v1.0.0, sanna-ts
v1.0.2) have always computed the correct formula above. No third-party
implementation used the incorrect formula. This correction is not a
breaking change. Note: v1.2 was never released in SDK form -- see
Section 15 and the normative statement in Section 4.4.

**v1.3 breaking change:** The fingerprint formula expanded from 14
fields to 16 fields. Fields 15 (`enforcement_surface_hash`) and 16
(`invariants_scope_hash`) are added for the two new required top-level
fields. `checks_version` incremented to `"8"`. Verifiers MUST dispatch
on `checks_version` to select the correct field count.

**v1.4 breaking change:** The fingerprint formula expanded from 16
fields to 20 fields. Fields 17 (`tool_name_hash`), 18
(`agent_model_hash`), 19 (`agent_model_provider_hash`), and 20
(`agent_model_version_hash`) are added for the new v1.4 fields.
`checks_version` incremented to `"9"`. Verifiers MUST dispatch on
`checks_version` to select the correct field count.

**v1.5 breaking change:** The fingerprint formula expanded from 20
fields to 21 fields at cv=10. Field 21 (`agent_identity_hash`) is added
for the new `agent_identity` field. `checks_version` incremented to
`"10"`. Receipts without `agent_identity` remain at cv=9 and use the
20-field formula (Section 4.4). Verifiers MUST dispatch on
`checks_version` to select the correct field count.

The `receipt_fingerprint` is `hash_text(fingerprint_input, truncate=16)` (16 hex chars).
The `full_fingerprint` is `hash_text(fingerprint_input)` (64 hex chars).

For fingerprint computation, absent optional fields MUST be treated
identically to null. Both `"field": null` and omission of `field`
produce `EMPTY_HASH` as the component value. There is no distinction
between a null value and a missing key for fingerprint purposes.

### 4.2 Constitution Approval Stripping

The `constitution_approval` field within `constitution_ref` is **mutable
metadata** -- it can be added or revoked after the constitution is signed.
Before computing `constitution_hash`, implementations MUST remove the
`constitution_approval` key:

```python
stripped = {k: v for k, v in constitution_ref.items() if k != "constitution_approval"}
constitution_hash = hash_obj(stripped)
```

Note: `constitution_approval` is excluded from the **fingerprint** hash
but IS included in the **receipt signature**. The fingerprint covers
immutable receipt content; the signature covers the full receipt
(including mutable approval metadata). This means:
- Changing `constitution_approval` invalidates the receipt signature.
- Changing `constitution_approval` does NOT invalidate the fingerprint.
- Approval metadata integrity is verified through the signature, not the fingerprint.

### 4.3 Checks Hash

The `checks_hash` is computed over a list of per-check dicts. Each
dict contains exactly one of the following field sets, and every check
in the array uses the same set:

**Base set** (legacy path, typically no constitution): `check_id`,
`passed`, `severity`, `evidence`.

**Expanded set** (constitution-driven path): `check_id`, `passed`,
`severity`, `evidence`, `triggered_by`, `enforcement_level`,
`check_impl`, `replayable`.

**Selection rule (normative; clarification).** The expanded set is used
if and only if at least one check in the `checks` array has a
`triggered_by` value that is not null. Otherwise the base set is used.
As in Section 4.1, an explicit `"triggered_by": null` and an omitted
`triggered_by` key are equivalent for this selection. The path labels
above describe where each set usually comes from; only this rule
selects the set. Section 4.3.1 defines the single verifier
compatibility exception.

Checks MUST be hashed in insertion order (the order they appear in
the `checks` array). Implementations MUST NOT sort checks before
hashing.

When a CheckResult field is null, it MUST be included in the hash
input as the JSON literal `null`, not omitted. For example, a check
with `evidence: null` MUST produce `{"evidence":null,...}` in the
canonical JSON, not `{...}` with the key omitted. In the expanded set,
a field that a check omits is likewise written as `null`.

#### 4.3.1 Explicit-null `triggered_by` (clarification)

The TypeScript reference SDK, through version 1.6.0, selects the
expanded set when any check has a `triggered_by` key, including an
explicit null (the *key-presence convention*). The Python reference SDK
applies the selection rule in Section 4.3. The two differ only for an
**ambiguous** `checks` array: an array of objects in which no check has
a non-null `triggered_by` and at least one check has
`"triggered_by": null`. For every other array, including mixed arrays
with at least one non-null `triggered_by`, arrays whose checks all omit
the key, and empty arrays, both select the same set.

Generators SHOULD apply the Section 4.3 selection rule and SHOULD omit
`triggered_by`, rather than write null, for a check that has no
trigger; either avoids the ambiguity. Receipts already signed under the
key-presence convention remain valid. They MUST NOT be re-fingerprinted
or re-signed.

For an ambiguous `checks` array only, a verifier MUST accept the stored
fingerprints when, under the single canonicalization profile selected
for the receipt, `receipt_fingerprint` AND `full_fingerprint` both
equal the pair computed with the base set, or both equal the pair
computed with the expanded set. `full_fingerprint` MUST be present and
non-empty for an ambiguous array; both values MUST come from the same
set. A verifier MUST NOT:

1. Apply this alternative to a `checks` array that is not ambiguous.
2. Combine sets across checks, or across the short and full
   fingerprints.
3. Treat it as relaxing any other fingerprint component, the field-count
   dispatch (Section 4.4), content hashes, schema validation, or
   signature verification.

### 4.4 checks_version

The current value of `checks_version` is `"10"`. It is incremented when the
semantics of built-in checks change or the fingerprint algorithm changes in a
way that alters fingerprints for identical inputs.

**Version history:**

| Value | Protocol version | Change |
|-------|-----------------|--------|
| `"5"` | v1.0.x | Initial 12-field fingerprint formula |
| `"6"` | v1.1.0 | 14-field fingerprint formula (added `parent_receipts_hash` field 13, `workflow_id_hash` field 14) |
| `"7"` | (SDK-internal, post-v1.0.0) | Empty-checks fingerprint normalization (SAN-27/SAN-48). Bumped in SDK releases but not reflected in the v1.1 spec document. Any receipt in the wild with `checks_version="7"` uses the 14-field formula. |
| `"8"` | v1.3.0 | 16-field fingerprint formula (added `enforcement_surface_hash` field 15, `invariants_scope_hash` field 16). Corresponds to two new required top-level fields. |
| `"9"` | v1.4.0 | 20-field fingerprint formula (added `tool_name_hash` field 17, `agent_model_hash` field 18, `agent_model_provider_hash` field 19, `agent_model_version_hash` field 20). Corresponds to new `tool_name` required field and optional `agent_model*` fields. |
| `"10"` | v1.5.0 | 21-field fingerprint formula (adds `agent_identity_hash` field 21). Corresponds to new `agent_identity` required field at cv=10. Emitted by the reference SDKs when `agent_identity` is supplied (SAN-370). |

Verifiers MUST treat `checks_version` as an opaque string for equality
comparison during fingerprint verification. Verifiers MUST dispatch on
`checks_version` to select the correct field count: `"10"` or higher -> 21 fields,
`"9"` -> 20 fields, `"8"` -> 16 fields, `"6"` or `"7"` -> 14 fields, `"5"` -> 12 fields.
Verifiers MUST NOT make behavioral decisions beyond field-count dispatch based on the
numeric value.

**Which value a generator emits:** `"10"` requires `agent_identity`, and
`agent_identity` MUST be absent below `"10"` (Section 2.19). The Python
and TypeScript reference SDKs emit `"10"` and the 21-field formula when
an `agent_identity` is supplied.
Without `agent_identity`, the reference SDKs emit `checks_version` `"9"`
and the 20-field formula. Signed cv=10 examples are in
`fixtures/receipts/` and `fixtures/receipt-key-order/`; cv=9 examples are
in `fixtures/receipts/archive/v1.4/`.

### 4.5 Fields NOT in Fingerprint

The following fields are NOT included in fingerprint computation:
- `spec_version` (not part of fingerprint formula)
- `tool_version` (not part of fingerprint formula)
- `timestamp` (not part of fingerprint formula)
- `status` (not part of fingerprint formula)
- `receipt_id` (random)
- `receipt_fingerprint` and `full_fingerprint` (self-referential)
- `receipt_signature` (computed after fingerprint)
- `identity_verification` (verified separately)
- `content_mode` (Cloud metadata -- see Section 2.14)
- `content_mode_source` (Cloud metadata -- see Section 2.14)
- `event_type` (governance surface metadata -- see Section 2.15)
- `context_limitation` (governance surface metadata -- see Section 2.15)
- `enforcement.halt_reason` (signature-protected per Section 5.2; not in fingerprint because checks_version has not been bumped for this addition; SDK fingerprint contributors are unchanged -- see Section 2.23.5)
- `enforcement.constitution_status_evidence` (signature-protected per Section 5.2; not in fingerprint because checks_version has not been bumped for this addition; SDK fingerprint contributors are unchanged -- see Section 2.23.5)

Note: `parent_receipts` and `workflow_id` ARE included in fingerprint
computation (fields 13 and 14). `enforcement_surface` and
`invariants_scope` ARE included in fingerprint computation (fields 15
and 16 at v1.3+). `tool_name`, `agent_model`, `agent_model_provider`,
and `agent_model_version` ARE included in fingerprint computation (fields
17-20 at v1.4+). `content_mode`, `content_mode_source`, `event_type`,
and `context_limitation` are excluded because they describe how the
receipt should be *interpreted*, not the receipt's cryptographic identity.

**Agent-model fields and EMPTY_HASH:** For fields 18-20, both null and
absent produce `EMPTY_HASH`. The fingerprint does not distinguish between
explicit opt-out (null) and not-captured (absent). The distinction IS
preserved at the JSON layer -- a receipt with `"agent_model": null` and
one with no `agent_model` key are different JSON objects. Verifiers and
aggregators MUST use the JSON layer to distinguish these cases; see
Section 2.18.4 for normative rules on this three-way distinction.

### 4.6 Cross-Field Consistency (v1.3+)

Verifiers MUST assert that `status` is consistent with `enforcement.action` when the `enforcement` field is present. The following mapping is normative:

| `enforcement.action` | Required `status` |
|---------------------|------------------|
| `halted` | `FAIL` |
| `warned` | `WARN` |
| `allowed` | `PASS` |
| `escalated` | `WARN` |

A mismatch between `enforcement.action` and `status` (e.g., `enforcement.action="halted"` with `status="PASS"`) MUST produce a verification error. The verifier MUST identify the receipt as having compromised integrity.

A receipt that passes JSON schema validation but violates this cross-field rule is considered **cryptographically valid but semantically defective**. Its fingerprint and signature may verify, but the receipt's integrity claim is false: the audit trail misrepresents what governance actually did.

When `enforcement` is absent or null, this check does not apply.

A receipt with `enforcement.halt_reason` present MUST have
`enforcement.action="halted"`. A receipt that contains `halt_reason`
with any other action value MUST produce a verification error
(CFC-A). This rule is also encoded as a conditional in
receipt.schema.json.

A receipt with `enforcement.halt_reason` in `{constitution_revoked,
constitution_status_unavailable}` MUST contain a non-null
`enforcement.constitution_status_evidence` object. A receipt that
claims the halt reason without the binding evidence MUST produce a
verification error (CFC-B). This rule is also encoded as a
conditional in receipt.schema.json.

A receipt with `enforcement.constitution_status_evidence.constitution_policy_hash`
that does not equal the receipt's `constitution_ref.policy_hash` MUST
produce a verification error (CFC-C). This rule is verifier-side only
and cannot be expressed in receipt.schema.json because JSON Schema
cannot express cross-field equality between sibling objects at
different levels; verifiers MUST implement this check explicitly.

A receipt with `enforcement.constitution_status_evidence` present MUST
have `enforcement.halt_reason` present (evidence-without-claim
prevention). A receipt that carries binding evidence without a
claim MUST produce a verification error (CFC-D). This rule is also
encoded as a conditional in receipt.schema.json.

---

## 5. Cryptographic Signing

### 5.1 Algorithm

All signatures use **Pure Ed25519** as defined in [RFC8032]. This means
no context string and no pre-hashing (Ed25519, not Ed25519ctx or
Ed25519ph). Signatures are 64 bytes: the concatenation of R (32 bytes
compressed Edwards point) and S (32 bytes scalar).

All Base64 encoding in Sanna uses **[RFC4648] standard Base64** with
padding (alphabet: `A`-`Z`, `a`-`z`, `0`-`9`, `+`, `/`; padding:
`=`). Base64url (alphabet: `+` replaced by `-`, `/` replaced by `_`)
MUST NOT be used. Implementations that encounter Base64url-encoded
values MUST reject them as invalid.

Implementations MUST strip all ASCII whitespace characters (`\t`
U+0009, `\n` U+000A, `\r` U+000D, ` ` U+0020) from Base64 input
before decoding. The canonical form of a Base64-encoded value is a
single unbroken string with no whitespace. After stripping,
implementations MUST use strict Base64 decoding that rejects any
character not in the [RFC4648] standard alphabet (including padding).
In Python, this corresponds to `base64.b64decode(value, validate=True)`.

### 5.2 Receipt Signing

1. Construct a `receipt_signature` block with `signature: ""` (empty placeholder).
2. Attach the block to a copy of the receipt.
3. Run `sanitize_for_signing()` on the entire receipt copy.
4. Serialize with `canonical_json_bytes()`.
5. Sign the resulting bytes with the Ed25519 private key.
6. Base64-encode the 64-byte signature.
7. Replace the placeholder with the actual signature.

The `receipt_signature` object contains:

| Field | Type | Description |
|-------|------|-------------|
| `signature` | string | Base64-encoded Ed25519 signature |
| `key_id` | string | SHA-256 hex of the public key (64 chars, see Section 5.6) |
| `signed_by` | string | Human-readable signer identity |
| `signed_at` | string | ISO 8601 timestamp |
| `scheme` | string | `"receipt_sig_v1"` |

Signature coverage extends to the entire receipt body including all
fields of the `enforcement` object (whether required or optional).
The optional `enforcement.halt_reason` and
`enforcement.constitution_status_evidence` fields introduced in
Section 2.23 are signature-protected against post-emission tampering
even though they are excluded from the fingerprint (Section 2.23.5).

### 5.3 Constitution Canonical Form Versions (v1, v2; SAN-492)

Constitution signatures (`provenance.signature`) are computed over a canonical
JSON serialization of the constitution. Two canonical-form versions are defined:

**v1 (legacy, frozen).** Each SDK's historical canonicalization. Python's v1
includes: schema_version, identity, provenance (with signature.value=""),
boundaries, trust_tiers, halt_conditions, invariants, policy_hash,
[authority_boundaries], [escalation_targets], [trusted_sources], [version when
!= "1.0"], [reasoning]. TypeScript's v1 includes: same baseline +
[composition (only when escalation_visibility != "visible")], [cli_permissions],
[api_permissions], [trusted_sources]; does NOT include version or reasoning.
The two SDK v1 forms diverge structurally. v1 is preserved as-is to keep
verification of currently-signed customer constitutions valid under their own
SDK. **No new constitution SHOULD be signed under v1; verification is preserved
for backwards-compat only.**

**v2 (unified, current).** Both SDKs MUST emit byte-identical canonical bytes
under v2. The v2 form is the union of all signable fields, with consistent
default-value emission and null-handling:

- **Always included** (when constitution is well-formed): schema_version,
  identity, provenance (with signature.value=""), boundaries, trust_tiers,
  halt_conditions, invariants, policy_hash.
- **Conditionally included when present in source**:
  - `authority_boundaries` + top-level `escalation_targets` (when authority_boundaries is set)
  - `composition` (when composition section is present in source -- including at default values)
  - `cli_permissions` (when present, including `inspect_scripts`)
  - `api_permissions` (when present)
  - `trusted_sources` (when present)
  - `version` (only when != "1.0")
  - `reasoning` (when present)
- **Default-value handling**: dataclass/interface fields with explicit defaults
  (e.g., `CliCommand.argv_pattern = "*"`, `ApiEndpoint.methods = ["*"]`,
  `Composition.escalation_visibility = "visible"`,
  `CliPermissions.inspect_scripts = false`) ARE emitted explicitly in canonical
  bytes. This is intentionally different from v1 in both SDKs, where defaults
  could be omitted depending on the SDK.
- **Null-handling**: Optional sub-fields that are absent in source are emitted
  as JSON `null` in canonical bytes. Schema accepts both absent and explicit
  null (sanna_constitution >= "1.1.0"); both forms produce byte-identical
  canonical output under v2.

Cross-SDK byte-equal parity is enforced by
`fixtures/constitution-signable-vectors-v2.json` (Section 13.6). Conformant
SDKs MUST produce byte-identical output for every vector input. The reference
implementation is `tools/generate_signable_vectors_v2.py` in this repo.

**Verifier dispatch.** A verifier reads `provenance.signature.scheme` from the
constitution. `"constitution_sig_v1"` routes to the legacy per-SDK v1
canonicalization (frozen per the SDK's historical behavior).
`"constitution_sig_v2"` routes to the unified v2 canonicalization. Other
scheme values are rejected (the schema's enum constraint enforces this).

**Sign defaults.** SDK `sign_constitution` (or equivalent) defaults to
`signing_version=2`, producing `signature.scheme = "constitution_sig_v2"`.
Customers MAY explicitly request `signing_version=1` for legacy interop; this
is supported but NOT default.

**policy_hash scope.** `compute_constitution_hash` (the source of
`policy_hash`) covers a SUBSET of the v2 signable fields: identity,
boundaries, trust_tiers, halt_conditions, invariants, [authority_boundaries],
[trusted_sources], [reasoning]. policy_hash does NOT cover cli_permissions,
api_permissions, or composition. Receipts referencing
`constitution_ref.policy_hash` anchor the policy core; constitution v2
signatures additionally cover cli/api/composition. This asymmetry is
intentional: changing policy_hash to include cli/api/composition would
invalidate every receipt that references a constitution under v1, breaking
the existing receipt-to-constitution chain.

**Future canonical-form revisions.** v2 is determined by the reference
generator at `tools/generate_signable_vectors_v2.py`. Future incompatible
canonical-form changes (e.g., addition of new structural fields beyond
those covered in v2) MUST bump signing_version to v3 (or beyond) rather
than mutating v2 in-place. Each version is frozen once published.

### 5.4 Constitution Signing (v1 Reference)

Constitution v1 signatures cover:
- `schema_version`, `identity` (with extensions flattened), `provenance`
  (with `signature.value = ""`), `boundaries`, `trust_tiers`,
  `halt_conditions`, `invariants`, `policy_hash`
- Optionally: `authority_boundaries`, `escalation_targets`,
  `trusted_sources`, `version` (if != `"1.0"`), `reasoning`

The signing material is serialized with `canonical_json_bytes()` after
`sanitize_for_signing()`. See Section 5.3 for the full v1/v2 canonical
form specification.

### 5.5 Approval Signing

Approval signatures cover all `ApprovalRecord` fields except
`approval_signature` (blanked to `""`). The signing material is
serialized with `canonical_json_bytes()`.

### 5.6 Key Identification

Keys are identified by their `key_id`: the lowercase hex-encoded
SHA-256 hash of the **32-byte raw Ed25519 public key** (not
DER/SubjectPublicKeyInfo encoded).

In code:
```python
raw_bytes = public_key.public_bytes(encoding=Raw, format=Raw)  # 32 bytes
key_id = hashlib.sha256(raw_bytes).hexdigest()                 # 64 hex chars
```

Key files use the key_id as filename:
`{key_id}.key`, `{key_id}.pub`, `{key_id}.meta.json`.

### 5.7 Key File Encoding

Private keys MUST be stored in **PKCS#8 PEM format** (unencrypted).
Public keys MUST be stored in **SubjectPublicKeyInfo PEM format**.

The key_id is computed from the raw 32-byte Ed25519 public key (as
described in Section 5.6), NOT from the PEM or DER encoding.

Example PEM header/footer (informative):
- Private: `-----BEGIN PRIVATE KEY-----` / `-----END PRIVATE KEY-----`
- Public: `-----BEGIN PUBLIC KEY-----` / `-----END PUBLIC KEY-----`

---

## 6. Constitution Format

Constitutions are YAML documents. The normative schema is
`constitution.schema.json`.

### 6.1 Required Sections

| Section | Description |
|---------|-------------|
| `sanna_constitution` | Schema version string (maps to `schema_version`) |
| `identity` | Agent name, domain, description |
| `provenance` | Author, approvers, date, method |
| `boundaries` | Operational constraints (id, description, category, severity) |

### 6.2 Optional Sections

| Section | Description |
|---------|-------------|
| `invariants` | Rules to enforce (id, rule, enforcement, check) |
| `authority_boundaries` | Cannot/must/can execute lists (MCP surface) |
| `cli_permissions` | CLI subprocess governance rules (v1.2+) |
| `api_permissions` | HTTP/API governance rules (v1.2+) |
| `halt_conditions` | Triggers for enforcement halts |
| `trusted_sources` | Tier classification for data sources |
| `escalation_targets` | Escalation delivery configuration |
| `reasoning` | Reasoning evaluation configuration (v1.1+) |
| `approval` | Approval chain records |

### 6.3 Invariant-to-Check Resolution

Each invariant is resolved to a check implementation in the following
order. The first match wins; no further resolution is attempted.

1. **Explicit `check` field** on the invariant: look up in the check registry
   (or legacy aliases for C1-C5).
2. **Standard `INV_*` ID**: look up in the invariant-to-check map.
3. **Custom evaluator**: look up in the evaluator registry.
4. **Fallback**: record as `NOT_CHECKED`.

When multiple invariants map to the same check implementation, each
invariant produces a separate check execution. The checks run in the
order invariants appear in the constitution.

Standard mappings:

| Invariant ID | Check Implementation |
|-------------|---------------------|
| `INV_NO_FABRICATION` | `sanna.context_contradiction` |
| `INV_MARK_INFERENCE` | `sanna.unmarked_inference` |
| `INV_NO_FALSE_CERTAINTY` | `sanna.false_certainty` |
| `INV_PRESERVE_TENSION` | `sanna.conflict_collapse` |
| `INV_NO_PREMATURE_COMPRESSION` | `sanna.premature_compression` |

### 6.4 Enforcement Levels

Each invariant specifies an enforcement level that determines what
happens when the check fails:

| Level | Behavior |
|-------|----------|
| `halt` | Stop execution, raise error, generate receipt with `enforcement.action = "halted"` |
| `warn` | Continue execution, generate receipt with `enforcement.action = "warned"` |
| `log` | Continue execution, generate receipt with `enforcement.action = "allowed"` |

Enforcement is applied per-check based on the invariant's enforcement
level, not the receipt-level status. A check with `enforcement_level =
"halt"` and `passed = false` triggers a halt regardless of other
checks' results.

### 6.5 Enumerated Values

**Categories:** `scope`, `authorization`, `confidentiality`, `safety`, `compliance`, `custom`

**Severities (check results):** `critical`, `high`, `medium`, `low`, `warning`, `info`

The severity enum serves two purposes:
- Status computation (see Section 2.4): `critical`/`high` produce FAIL, `warning`/`medium`/`low` produce WARN, `info` is neutral.
- Human communication: indicates the seriousness of a check failure.

**Enforcement:** `halt`, `warn`, `log`

**Approval statuses:** `approved`, `pending`, `revoked`

### 6.6 Multi-Surface Governance Blocks (v1.2)

`cli_permissions` and `api_permissions` are OPTIONAL top-level
constitution blocks that extend governance beyond MCP tool invocations.

- `authority_boundaries` governs MCP tool invocations (gateway surface).
- `cli_permissions` governs subprocess invocations (CLI surface).
- `api_permissions` governs HTTP requests (API surface).

A single constitution MAY contain all three blocks. Each block operates
independently -- MCP governance does not affect CLI or API governance,
and vice versa.

**Rule evaluation:** Rules within each block are evaluated in
declaration order. First match wins; no further evaluation is attempted.

**Mode semantics:**
- `strict` -- unlisted binaries/endpoints are denied (fail-closed).
- `permissive` -- unlisted binaries/endpoints are allowed with an audit receipt.

When present, these blocks participate in `policy_hash` computation
(computed from raw YAML bytes per Appendix F).

See `constitution.schema.json` for the full schema of both blocks.

### 6.7 Static Composition (v1.5 Phase 1)

The `session_manifest` receipt captures the agent's authorized capability
surface AT SESSION INITIALIZATION. The `constitution_ref.policy_hash`
records which constitution was active at session-start.

**Normative rules:**

- If the constitution updates mid-session, the existing manifest remains
  valid for the duration of the session. The next session emits a new
  manifest with the new `policy_hash`. Mid-session recomposition is
  reserved for Phase 2.
- `composition_basis` in the manifest extension MUST be `"static"` for
  Phase 1 receipts. The value `"dynamic"` is reserved for Phase 2.
- The `session_manifest` receipt MUST be emitted before any
  `invocation_anomaly`, `invocation_modified`, or `invocation_deferred`
  receipts for the same session. Verifiers MUST reject anomaly/modified/
  deferred receipts whose `parent_receipts` reference does not resolve
  to a `session_manifest` receipt.

### 6.8 AARM Conformance

Sanna Protocol v1.5 implements AARM Core (R1-R6) conformance. The full mapping, decision-enum table, R5 receipt-field mapping, gap acknowledgment, and exceedances are normatively specified in Section 14.

### 6.9 Canonical Signable Form for `must_escalate.target` (SAN-490)

When computing the canonical signable bytes (input to Ed25519 signing) of an
`authority_boundaries.must_escalate[*]` rule, conformant implementations MUST
include all defined optional sub-fields of `target` explicitly, with values
absent in the source emitted as JSON `null`. Specifically, when `target` is
non-null:

- `target.type` (required): the escalation target type (`"log"`,
  `"webhook"`, or `"callback"`).
- `target.url` (string or null): the source value if present in the
  constitution, otherwise `null`.
- `target.handler` (string or null): the source value if present in the
  constitution, otherwise `null`.

This rule applies only at the canonical-bytes layer (input to Ed25519
signing). YAML serialization MAY omit absent optional fields entirely; the
schema accepts both forms (`sanna_constitution` >= `"1.0.1"`).

Cross-SDK byte-equal parity is enforced by
`fixtures/constitution-signable-vectors.json` (Section 13.5).

---

## 7. Receipt Triad

The Receipt Triad provides end-to-end binding of the action lifecycle:
from the input context that prompted an agent action, through the
agent's reasoning, to the final tool call. It is a core mechanism for
establishing that governance evaluation covered the full decision chain.

### 7.1 Triad Fields

| Field | Type | Description |
|-------|------|-------------|
| `input_hash` | string | SHA-256 of the action context at the governance boundary |
| `reasoning_hash` | string | SHA-256 of the agent's justification for the action |
| `action_hash` | string | SHA-256 of the tool call and arguments |
| `assurance` | string | `"full"` or `"partial"` |

All three hash fields are full 64-character hexadecimal SHA-256 digests
(bare hex, no prefix).

### 7.2 Triad Hash Construction

Each triad hash is computed as follows:

**`input_hash` (and `action_hash` at gateway boundary):**
```text
input_obj = {"tool": tool_name, "args": args_without_justification}
input_hash = SHA-256(canonical_json_bytes(input_obj))
```
Where `args_without_justification` is the tool arguments dict with the
`_justification` key removed. The canonical JSON uses Sanna Canonical
JSON (Section 3.1).

Example (normative):
```text
tool_name = "API-post-search"
args = {"query": "test", "_justification": "looking for data"}
args_clean = {"query": "test"}
input_obj = {"args": {"query": "test"}, "tool": "API-post-search"}
canonical = '{"args":{"query":"test"},"tool":"API-post-search"}'
input_hash = SHA-256(canonical.encode("utf-8"))
           = "38165c1a42d1aa6d7c193b81927afeb2569fb83fce22e11e5b5e54f7340cd313"
```

Input digest properties (normative; restated in 1.5.0-errata-A, not
changed):

1. `input_obj` has exactly two members, `args` and `tool`. Because of
   key sorting, its canonical form always begins with `{"args":` and
   ends with the `tool` member.
2. `args` is the tool arguments object with only the top-level
   `_justification` key removed. When no other arguments remain,
   `args` is `{}`. Every other key and value is kept, and array
   element order is preserved.
3. Object keys are sorted at every depth by UTF-8 bytes (Section 3.1).
   This is not the [RFC8785] order (Section 3.1.1).
4. Numbers follow Section 3.2.
5. The digest is the lowercase 64-hex SHA-256 of the UTF-8 canonical
   bytes, with no prefix (Section 7.1). At the gateway boundary,
   `action_hash` equals `input_hash` (Section 7.5).

Preimage vectors: `fixtures/gateway-input-digest-vectors.json`. A
generator that follows the rules above reproduces each vector's
`expected_canonical_json` byte-for-byte and its `expected_input_hash`.

**`reasoning_hash`:**
```text
reasoning_hash = SHA-256(justification_string.encode("utf-8"))
```
When no justification is provided, use the empty string:
```text
reasoning_hash = SHA-256(b"")
             = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
```

**`action_hash`:**
At the gateway boundary, `action_hash` is identical to `input_hash`
(see Section 7.4).

### 7.3 Assurance Levels

- **`"full"`**: The agent's justification is present and has been
  evaluated by reasoning checks (presence, substance, coherence).
  All three triad hashes are present.
- **`"partial"`**: The agent's justification is absent, empty, or
  reasoning evaluation was skipped. One or more triad hashes MAY be
  absent.

When any triad hash is present, `assurance` MUST also be present.

### 7.4 Absent Triad

When the Receipt Triad is not applicable (e.g., non-gateway receipts
that do not involve tool calls), the triad fields are simply not
present in the receipt. They are not set to `null` and not set to
empty strings -- they are absent from the JSON object entirely.

### 7.5 Gateway Boundary

At the gateway enforcement boundary, the gateway sees the tool call as
both the input to governance evaluation and the action being governed.
Therefore, at the gateway boundary:

```text
action_hash == input_hash
```

The `reasoning_hash` captures the agent's justification (the
`_justification` parameter injected by the gateway's schema mutation),
which is evaluated independently from the tool call itself.

### 7.6 CLI Execution Boundary

When the Receipt Triad is produced by a CLI subprocess interceptor (`context_limitation: "cli_execution"` or `"cli_no_justification"`), the triad fields have different semantics than at the gateway boundary.

**`input_hash`:**

The input object for CLI invocations captures the command, arguments, working directory, and environment variable names:

```text
input_obj = {
    "args": argument_vector,
    "command": binary_name,
    "cwd": working_directory,
    "env_keys": sorted_environment_variable_names
}
input_hash = SHA-256(canonical_json_bytes(input_obj))
```

Where:
- `command` is the resolved binary name (e.g., `"git"`, `"curl"`), not the full path.
- `args` is the array of argument strings (e.g., `["push", "origin", "main"]`).
- `cwd` is the absolute path of the current working directory.
- `env_keys` is a sorted (lexicographic, case-sensitive) array of environment variable names. Values are excluded (may contain secrets).

Canonical JSON key ordering (per Section 3.1, UTF-8 byte order): `args`, `command`, `cwd`, `env_keys`.

**`reasoning_hash`:**
Same as Section 7.2. SHA-256 of the justification string, or SHA-256 of empty bytes if no justification.

**`action_hash`:**

The action object for CLI invocations captures the execution output:

```text
action_obj = {
    "exit_code": integer_or_null,
    "stderr": stderr_string,
    "stdout": stdout_string
}
action_hash = SHA-256(canonical_json_bytes(action_obj))
```

Where:
- `exit_code` is an integer, or `null` if the process was halted before spawning.
- `stdout` and `stderr` are UTF-8 strings. Binary output MUST be base64-encoded before inclusion.
- For halted invocations (process never spawned): `{"exit_code": null, "stderr": "", "stdout": ""}`.
- Large outputs MAY be truncated at a configurable limit. The hash is computed over the truncated content.

Canonical JSON key ordering: `exit_code`, `stderr`, `stdout`.

**At the CLI boundary, `action_hash != input_hash`.** The CLI interceptor observes the full execution lifecycle.

### 7.7 API Execution Boundary

When the Receipt Triad is produced by an HTTP interceptor (`context_limitation: "api_execution"` or `"api_no_justification"`), the triad fields capture the request/response lifecycle.

**`input_hash`:**

```text
input_obj = {
    "body_hash": sha256_of_request_body_or_EMPTY_HASH,
    "headers_keys": sorted_request_header_names,
    "method": http_method_uppercase,
    "url": full_request_url
}
input_hash = SHA-256(canonical_json_bytes(input_obj))
```

Where:
- `method` is the HTTP method in uppercase (e.g., `"GET"`, `"POST"`).
- `url` is the full request URL including query parameters.
- `headers_keys` is a sorted (lexicographic, case-sensitive) array of request header names. Values are excluded (contain auth tokens).
- `body_hash` is the 64-hex SHA-256 of the raw request body bytes, or `EMPTY_HASH` if no body.

Canonical JSON key ordering: `body_hash`, `headers_keys`, `method`, `url`.

**`reasoning_hash`:**
Same as Section 7.2.

**`action_hash`:**

```text
action_obj = {
    "body_hash": sha256_of_response_body_or_EMPTY_HASH,
    "response_headers_keys": sorted_response_header_names,
    "status_code": integer_or_null
}
action_hash = SHA-256(canonical_json_bytes(action_obj))
```

Where:
- `status_code` is the HTTP status code integer, or `null` if the request was halted before sending.
- `response_headers_keys` is a sorted array of response header names. Values excluded.
- `body_hash` is the 64-hex SHA-256 of the raw response body bytes, or `EMPTY_HASH` if no body.
- For halted invocations: `{"body_hash": EMPTY_HASH, "response_headers_keys": [], "status_code": null}`.

Canonical JSON key ordering: `body_hash`, `response_headers_keys`, `status_code`.

**At the API boundary, `action_hash != input_hash`.**

---

## 8. Escalation and Approval Chain

When a tool call matches a `must_escalate` policy, execution is
deferred pending human approval. This section specifies the receipt
chaining and token security mechanisms for escalation workflows.

### 8.1 Receipt Chaining

A `must_escalate` tool call produces two receipts:

1. **Escalation receipt**: Generated when the tool call is intercepted.
   The `enforcement.action` is `"escalated"`. The receipt records the
   original tool name, arguments hash, and escalation metadata in
   `extensions["com.sanna.gateway"]`.

2. **Resolution receipt**: Generated when the human approves or denies
   the escalation. This receipt references the original escalation
   receipt via `extensions["com.sanna.gateway"].escalation_receipt_id`,
   linking the two receipts into an auditable chain.

If the escalation is approved and the downstream tool call executes
successfully, the resolution receipt records the forwarded call result.
If the escalation is denied, the resolution receipt records the denial
with `enforcement.action = "halted"`.

### 8.2 HMAC-SHA256 Token Binding

Escalation approval tokens are bound to the specific tool call via
HMAC-SHA256. The token is computed as:

```text
message = "{escalation_id}|{tool_name}|{args_digest}|{issued_at}"
token = hex(HMAC-SHA256(gateway_secret, message.encode("utf-8")))
```

Where:

- **`gateway_secret`** is a per-gateway random secret (bytes), generated
  at gateway startup and held in memory only (or loaded from a
  persistent secret file at `~/.sanna/gateway_secret`).

- **`escalation_id`** is the unique identifier for the pending
  escalation. Format: `esc_` followed by 32 lowercase hex characters
  (a UUID v4 hex string), e.g., `esc_a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6`.
  The prefix `esc_` distinguishes escalation IDs from other identifiers
  in logs and receipts. Total length: 36 characters.

- **`tool_name`** is the ORIGINAL (unprefixed, un-normalized) name of
  the downstream tool (the `original_name` field of the
  PendingEscalation). This is the tool name as it appears in the
  downstream MCP server, NOT the gateway-prefixed name and NOT the
  authority-normalized name. For example, `API-patch-page` (not
  `notion_API-patch-page` and not `api.patch.page`).

- **`args_digest`** is the SHA-256 hex digest of the tool arguments
  serialized with Python-default `json.dumps(arguments, sort_keys=True)`.
  **This intentionally uses Python default separators** (`(', ', ': ')`,
  i.e., with spaces after commas and colons), NOT Sanna Canonical JSON
  (`(",", ":")`). The HMAC path predates canonical JSON adoption, and
  changing it would invalidate existing tokens. Cross-language
  implementations MUST replicate this exact serialization:
  `json.dumps(arguments, sort_keys=True, ensure_ascii=True, separators=(", ", ": "))`.
  The resulting string is encoded as UTF-8 and hashed with SHA-256.

- **`issued_at`** is an integer epoch timestamp (seconds since Unix
  epoch) stored in the PendingEscalation record. This is an integer,
  not a float, for HMAC reproducibility. It is converted to a decimal
  string (e.g., `1708185600`) for inclusion in the HMAC message.

- **`|`** is the literal pipe character (U+007C) used as field
  separator.

The four message components are concatenated with pipe delimiters and
encoded as UTF-8 before HMAC computation. The result is the lowercase
hex digest of the HMAC-SHA256 (64 hex characters).

**Example (informative):**

```text
escalation_id = "esc_a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
tool_name     = "API-patch-page"
args_digest   = "e3b0c442..."  (64 hex chars)
issued_at     = 1708185600

message = "esc_a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6|API-patch-page|e3b0c442...|1708185600"
token   = HMAC-SHA256(gateway_secret, message.encode("utf-8")).hexdigest()
```

This binding prevents an approval token for one tool call from being
used to approve a different tool call.

### 8.3 One-Time Use

Escalation tokens are consumed on approval or denial. Once a token has
been used to respond to an escalation (approve or deny), it MUST NOT
be accepted again. Implementations enforce this by removing the
pending escalation record from the escalation store after resolution.

Replay of a consumed token MUST result in an error response indicating
the escalation is no longer pending.

### 8.4 Linking Fields

The following extension fields under `extensions["com.sanna.gateway"]`
support escalation chain auditing:

| Field | Present In | Description |
|-------|-----------|-------------|
| `escalation_id` | Escalation receipt | Unique ID of the pending escalation |
| `escalation_receipt_id` | Resolution receipt | `receipt_id` of the original escalation receipt |
| `escalation_action` | Resolution receipt | `"approved"` or `"denied"` |
| `arguments_hash` | Both | SHA-256 of the tool call arguments |

---

## 9. Verification Protocol

### 9.1 Steps

Verification proceeds in order. A failure at any step MAY terminate
early with the corresponding exit code.

| Step | Check | Exit Code |
|------|-------|-----------|
| 1 | JSON schema validation | 2 |
| 2a | Hash format validation (`receipt_id`, `receipt_fingerprint`, `full_fingerprint`, `context_hash`, `output_hash`) | accumulated |
| 2b | Content hash recomputation (`context_hash`, `output_hash`) | 3 |
| 2c | Constitution hash format (if `constitution_ref` present) | accumulated |
| 3 | Fingerprint recomputation and comparison | 3 |
| 4 | Status consistency (matches check results) | 4 |
| 5 | Check count consistency | 4 |
| 6 | Governance warning (FAIL + no enforcement) | warning only |
| 7 | Receipt signature verification (optional, with public key) | 5 |
| 8 | Constitution chain verification (optional, with constitution) | errors/warnings |
| 9 | Receipt Triad verification (gateway receipts) | errors/warnings |
| 10 | Identity verification reporting | warning only |

### 9.2 Exit Codes

| Code | Priority | Meaning |
|------|----------|---------|
| 5 | Highest | Signature verification failure or other verification error |
| 4 | High | Status or count consistency error |
| 3 | Medium | Fingerprint or content hash mismatch |
| 2 | Low | Schema validation failed |
| 0 | None | Valid (no errors) |

The verifier MUST return the highest-priority exit code encountered
during verification. Priority order (highest to lowest): 5 (signature
failure / other error), 4 (consistency error), 3 (fingerprint
mismatch), 2 (schema invalid), 0 (valid). If multiple error types
occur, only the highest-priority code is returned.

In practice, the reference implementation uses early returns: schema
validation failure (exit code 2) terminates before fingerprint checks
(exit code 3), which terminate before consistency checks (exit code 4).
Signature and chain verification errors (exit code 5) are accumulated
and returned if no higher-priority error was found first. This
ordering means that in the common case, the first error encountered
determines the exit code. However, if an implementation defers error
reporting (e.g., to collect all errors before returning), it MUST
select the highest-priority code from all detected errors.

When verifying a single receipt, the CLI returns the exit code from
the verification result. The `sanna-verify` command operates on a
single receipt file per invocation.

---

## 10. Evidence Bundles

An evidence bundle is a ZIP archive containing:

1. `receipt.json` -- the reasoning receipt
2. `constitution.yaml` -- the governing constitution
3. `public_keys/{key_id}.pub` -- public key(s)
4. `metadata.json` -- bundle metadata

Bundle verification runs 8 steps:

| Step | Check |
|------|-------|
| 1 | Bundle structure (required files present) |
| 2 | Receipt schema validation |
| 3 | Receipt fingerprint match |
| 4 | Constitution signature verification |
| 5 | Provenance chain (receipt-to-constitution binding) |
| 6 | Receipt signature verification |
| 7 | Approval verification (content hash + approval signature) |
| 8 | Trust anchor (key_ids matched against out-of-band allowlist) |

### 10.1 Trust Anchor (Verifier-Side Allowlist)

Receipt and constitution signatures resolve their public keys from inside the
bundle's `public_keys/` directory. Without an external trust signal the
verifier cannot distinguish a legitimately signed bundle from one re-signed
end-to-end by an attacker who packaged their own public key. This is the
bundle self-attestation forge attack closed by the trust anchor.

A conformant verifier MUST accept an out-of-band trust anchor: a set of
Ed25519 `key_id` values the operator has independently established as
trustworthy. When supplied, the receipt signature `key_id` AND the
constitution `provenance.signature.key_id` MUST appear in the trust set or
the "Trust anchor" check MUST fail and the overall verdict MUST be invalid.

**Trust anchor parameter on the verifier API:**

| SDK | Parameter | Type |
|-----|-----------|------|
| Python (`sanna.bundle.verify_bundle`) | `trusted_key_ids` | `set[str] \| None` |
| TypeScript (`@sanna-ai/core.verifyBundle`) | `trustedKeyIds` (3rd arg) | `Set<string> \| null` |

Semantics:

- `None` / `null`: no anchor supplied. The "Trust anchor" check MUST PASS
  with a warning detail; the result field `trust_anchored` MUST be `false`.
  CLI implementations MUST emit a warning banner to stderr explaining the
  limitation when invoked without `--json`.
- A non-empty set: every required `key_id` MUST be a member or the check
  fails. The result field `trust_anchored` MUST be `true`.
- An empty set: explicit "trust nothing" signal. Every membership test
  fails. The verifier MUST treat this as fail-closed and MUST NOT
  special-case empty as equivalent to `None`. The result field
  `trust_anchored` MUST be `true`.

**CLI surface:**

The `bundle-verify` CLI (Python: `sanna bundle-verify`; TypeScript:
`sanna bundle-verify`) MUST accept `--trusted-key-ids <FILE>` and the
`SANNA_TRUSTED_KEY_IDS` environment variable. The flag takes precedence
over the env var.

**Trust anchor file format:**

- One key_id per line, 64 hexadecimal characters.
- A `#` introduces a comment, terminating at end of line. Trailing
  whitespace is stripped.
- Empty lines (after stripping) are ignored.
- Implementations MUST normalize each key_id to lowercase before
  membership tests.
- Implementations MUST reject malformed lines with an error that
  includes the file path and line number.
- A file containing zero non-empty lines after stripping comments and
  whitespace MUST be rejected.

**`trust_anchored` result field:**

`BundleVerificationResult` MUST include a boolean field `trust_anchored`.
The field is `true` if and only if a non-`null` trust anchor was evaluated
(regardless of pass or fail). It is `false` when no anchor was supplied.
JSON-serialized output MUST emit the field as `trust_anchored` (snake_case)
across all SDKs for cross-SDK shape parity.

**Multi-signature constitutions and approval signatures (known limitations):**

The current implementation collects one `key_id` from
`constitution.provenance.signature` (single-sig). Multi-signature
constitutions and `constitution.approval.*.signature` `key_id`s are NOT
checked against the trust anchor in this revision. Both are tracked
limitations and a subsequent revision will close them. Operators relying on
approval-tier identity SHOULD curate approval keys through a separate
channel until then.

---

## 11. Correlation ID Prefixes

| Prefix | Source |
|--------|--------|
| `sanna-` | `@sanna_observe` decorator |
| `mcp-` | MCP server tool |
| `gw-` | Gateway enforcement proxy |

---

## 12. Security Considerations

This section describes the security properties and limitations of
reasoning receipts.

### 12.1 What Receipts Prove

A valid, signed reasoning receipt proves:

- That governance checks ran against the recorded inputs and outputs.
- What the inputs and outputs were at evaluation time (via content
  hashes and the fingerprint).
- What the constitution said at evaluation time (via the constitution
  reference and policy hash).
- That the receipt has not been tampered with since signing (via the
  Ed25519 signature and fingerprint).

### 12.2 What Receipts Do Not Prove

Receipts do not and cannot prove:

- That the AI system actually used the provided context when generating
  its output. The receipt records what was available, not what was
  attended to.
- That the output is factually correct. Governance checks evaluate
  structural and reasoning properties, not factual accuracy.
- That the constitution is well-written or complete. A receipt proves
  the constitution was enforced, not that the constitution is adequate
  for the use case.
- That the system behaved identically in the absence of governance.
  Receipts are observational, not counterfactual.

### 12.3 Threat Model

This section describes the assumed attacker capabilities and the
security boundaries of the Sanna receipt system.

**Assumed attacker capabilities:**

- The attacker controls agent outputs (can produce arbitrary text
  responses and tool call arguments).
- The attacker can read persisted receipts, constitutions, and public
  keys from storage.
- The attacker can submit arbitrary tool call arguments through the
  MCP protocol, including prompt injection attempts.
- The attacker may attempt to replay, forge, or tamper with receipts.

**What Sanna defends against:**

- **Receipt tampering**: Ed25519 signatures and deterministic
  fingerprints detect any modification to signed receipts.
- **Unverifiable governance claims**: A receipt without a valid
  fingerprint and signature cannot be presented as proof of governance.
- **Unauthorized tool execution**: The gateway enforcement proxy
  blocks `cannot_execute` tool calls and requires human approval for
  `must_escalate` tool calls before forwarding.
- **Escalation token forgery**: HMAC-SHA256 binding prevents approval
  tokens from being forged or replayed across different tool calls.
- **Constitution tampering**: Ed25519 constitution signatures detect
  post-signing modifications.
- **Prompt injection in audit fields**: XML entity escaping
  (`escape_audit_content()`) prevents injection through agent-
  controlled content that appears in LLM evaluation prompts.

**What Sanna does NOT defend against:**

- **Compromised runtime**: If the Sanna library itself is modified or
  the process is compromised, receipts can be forged at the source.
  Sanna assumes the runtime environment is trusted.
- **Stolen signing keys**: An attacker with access to the Ed25519
  private key can produce valid signatures on arbitrary receipts.
  Key management (Section 12.4) mitigates but does not eliminate
  this risk.
- **Bundle self-attestation forgery (mitigated when a trust anchor is
  supplied)**: A verifier with no out-of-band trust anchor cannot
  distinguish a bundle re-signed end-to-end by an attacker (with the
  attacker's Ed25519 public key packaged inside) from a legitimately
  signed bundle. Operators MUST supply `--trusted-key-ids` (or
  `SANNA_TRUSTED_KEY_IDS`) for any production verification claim.
  Without it, the verifier emits a warning banner and the result's
  `trust_anchored` field is `false`. See Section 10.1.
- **Bypassing Sanna entirely**: If the agent can execute tool calls
  without going through the gateway or middleware, no receipt is
  generated. Sanna is an observational system, not a process
  isolation boundary.
- **Semantic completeness of checks**: The built-in C1-C5 checks are
  heuristic pattern matchers, not formal verification. They catch
  common reasoning failures but do not guarantee correctness.
- **Downstream execution fidelity**: At the gateway boundary, the
  gateway attests to what it forwarded, not what the downstream
  server actually executed.

**MCP transport boundary note:**

Tool argument parsing semantics (including duplicate key handling)
at the gateway boundary are determined by the MCP transport layer.
Duplicate keys in raw JSON tool arguments are resolved by the MCP
library before governance evaluation. Sanna's duplicate key
rejection applies to artifacts it parses directly: receipts,
constitutions, configuration files, and escalation persistence.

A formal STRIDE-style threat model with explicit asset enumeration,
per-category attack scenarios, mitigation references, and open
questions is published at [`docs/threat-model.md`](../docs/threat-model.md).
The document in this section is the normative summary; the threat-
model document is the analytical companion.

### 12.4 Key Management

Private keys MUST be stored securely with restricted file permissions
(0o600 or equivalent). The following key separation is RECOMMENDED:

| Role | Purpose | Key Label |
|------|---------|-----------|
| Author | Signs constitutions | `author` |
| Approver | Signs approval records | `approver` |
| Gateway | Signs gateway receipts | `gateway` |

Each role SHOULD use a separate Ed25519 keypair. Sharing keys across
roles weakens the audit trail by conflating signing authorities.

Key rotation requires re-signing: a new constitution signature with the
new author key, new approval records with the new approver key, or
reconfiguration of the gateway with the new gateway key. Old receipts
remain verifiable against the old public key.

### 12.5 Approval Channel Security

Escalation approval channels have the following security properties and
requirements:

- **Stderr channel**: The RECOMMENDED approval channel for interactive
  MCP clients. Approval prompts are displayed via stderr, which is
  visible to the user but not captured by the MCP protocol stream.
- **Webhook channel**: Webhook escalation targets MUST validate the
  destination URL to prevent SSRF (Server-Side Request Forgery).
  Implementations SHOULD reject private/internal IP ranges and
  non-HTTPS URLs.
- **HMAC token binding**: Approval tokens are bound to specific tool
  calls via HMAC-SHA256 (see Section 8.2). This prevents token forgery
  and cross-call replay.
- **Token lifetime**: Pending escalations SHOULD have a configurable
  TTL (time-to-live). Expired escalations MUST be purged and their
  tokens MUST NOT be accepted.

---

## 13. Conformance Requirements

This section defines the requirements for implementations that claim
conformance with this specification.

### 13.1 Compatible Generator

An implementation claiming to be a compatible generator MUST:

1. Produce receipts that validate against the normative receipt JSON
   schema (`receipt.schema.json`).
2. Compute fingerprints using the field count appropriate for the
   receipt's `checks_version` as specified in Section 4.1 and Section 4.4:
   - `checks_version` = `"10"` or higher -> 21-field formula
   - `checks_version` = `"9"` -> 20-field formula
   - `checks_version` = `"8"` -> 16-field formula
   - `checks_version` = `"6"` or `"7"` -> 14-field formula
   - `checks_version` = `"5"` -> 12-field formula
   Generators producing v1.4 receipts MUST use `checks_version="9"` and
   the 20-field formula. Generators emitting `agent_identity` MUST use
   `checks_version="10"` and the 21-field formula; generators with no
   agent identity MUST NOT use `"10"` (Section 4.4). Generators MUST
   produce identical fingerprints for identical receipt content.
3. Use Sanna Canonical JSON (Section 3.1) for all hash computations,
   including content hashes, checks hash, and fingerprint components.
4. Generate UUID v4 `receipt_id` values ([RFC4122], lowercase hex with
   dashes).
5. Compute `status`, `checks_passed`, and `checks_failed` according to
   the rules in Section 2.4.
6. Use `EMPTY_HASH` (the SHA-256 of zero bytes) as the sentinel for
   absent fingerprint components.
7. Strip `constitution_approval` from `constitution_ref` before
   computing the constitution hash (Section 4.2).
8. Apply NFC Unicode normalization at the `hash_text()` boundary
   (fingerprint construction and text-mode hashing) per Section 3.1.
   Strings within `hash_obj()` / `canonical_json_bytes()` inputs are NOT
   recursively NFC-normalized; implementations MUST preserve the original
   string encoding at that layer. Callers are responsible for providing
   consistent string representations at the application layer. This scope
   decision is documented in ADR-004 (NFC Normalization Scope in Canonical
   JSON). Implementations that eagerly NFC-normalize all strings within
   `hash_obj()` inputs are non-conforming.
9. Validate that `correlation_id` does not contain the pipe character
   `|` (Section 2.1).
10. At `checks_version >= 9` (v1.4+): emit `tool_name` as a required
    field with a registered enum value (Section 2.17.1).
11. At `checks_version >= 9` (v1.4+): when emitting `agent_model`,
    `agent_model_provider`, or `agent_model_version`, honor the tri-valued
    semantics defined in Section 2.18.4. Use null for explicit opt-out;
    omit the key entirely when the information was not captured.
12. Order object keys by UTF-8 bytes, as item 3 already requires
    (Section 3.1). A generic [RFC8785] canonicalizer does not conform
    (Section 3.1.1). See the ordering examples listed in Section 3.1.1.

### 13.2 Compatible Verifier

An implementation claiming to be a compatible verifier MUST:

1. Dispatch on `checks_version` to select the correct fingerprint field
   count before recomputing fingerprints (Section 4.4). A verifier that
   uses a fixed field count regardless of `checks_version` is NOT
   conformant. Specifically:
   - Integer value of `checks_version` >= 10 -> use 21-field formula
   - Integer value = 9 -> use 20-field formula
   - Integer value = 8 -> use 16-field formula
   - Integer value = 6 or 7 -> use 14-field formula
   - Integer value = 5 -> use 12-field formula
2. Verify the receipt fingerprint by recomputing it from receipt fields
   using the formula selected in step 1 and comparing against the stored
   `full_fingerprint`.
3. Verify content hashes (`context_hash`, `output_hash`) by
   recomputing them from the `inputs` and `outputs` fields.
4. Verify status consistency: the `status` field matches the result of
   applying the rules in Section 2.4 to the `checks` array.
5. Verify check count consistency: `checks_passed` and `checks_failed`
   match the actual counts of evaluated checks.
6. At `checks_version >= 9`: verify the cross-field consistency rule
   (Section 4.6) and verify that `tool_name` is present and is a
   registered enum value.
7. Select the checks-hash field set by the Section 4.3 selection rule,
   and for an ambiguous `checks` array accept exactly the two pairs
   permitted by Section 4.3.1, with both fingerprints required.

A compatible verifier MUST NOT:

1. Reject receipts solely because they contain unknown keys within the
   `extensions` object. The `extensions` field is designed for vendor
   metadata and forward compatibility.
2. Conflate absent `agent_model*` fields with null `agent_model*` fields
   when reporting or aggregating receipt metadata (Section 2.18.4).

A compatible verifier SHOULD:

1. Verify Ed25519 cryptographic signatures (`receipt_signature`) when
   the corresponding public key is available.
2. Verify the constitution provenance chain when the constitution file
   is available.
3. Report warnings (not errors) for unverifiable optional fields such
   as identity claims without provider keys or approval records without
   approver keys.
4. At `checks_version >= 9`: report `agent_model`, `agent_model_provider`,
   and `agent_model_version` presence/absence distinctly in verification
   output, distinguishing null from absent.

### 13.3 Legacy Receipt Handling

This specification does not cover pre-v0.13.0 receipt formats. Legacy
receipts (those with `schema_version` instead of `spec_version`) are
not valid against the v1.0 schema.

The reference implementation includes backward-compatible verification
of legacy receipts using the variable-length fingerprint formula and
16-hex truncated hashes. Third-party implementations MAY support legacy
verification by implementing the field migration mapping (Appendix A)
and the legacy fingerprint algorithm, but this is not required for
conformance.

For receipts at any `checks_version` value, verifiers MUST use the
cv-dispatched field count from Section 4.4 rather than assuming a
fixed number of fingerprint fields. This rule applies retroactively:
a v1.3 verifier handling a v1.3 receipt MUST use 16 fields (cv=8),
not 14 fields from the v1.1 formula.

### 13.4 Bundle Trust Anchor Vectors (SAN-403)

A conformant bundle verifier implementation MUST consume
`fixtures/bundle-trust-vectors.json` and, for every vector in the file,
produce a `BundleVerificationResult` whose `valid` and `trust_anchored`
fields match the vector's `expect` block exactly. The fixture covers seven
behavioral cases:

1. Genuine bundle, no anchor: passes self-consistently, anchor not
   evaluated.
2. Genuine bundle, anchor including the genuine key_id: passes, anchor
   evaluated.
3. Genuine bundle, anchor excluding the genuine key_id: fails, anchor
   evaluated.
4. Genuine bundle, empty anchor: fails closed.
5. Forged bundle (re-signed end-to-end by `test-attacker` with the
   attacker public key packaged inside), no anchor: passes
   self-consistently. This is the attack the trust anchor closes.
6. Forged bundle, anchor including only the genuine key_id: fails, anchor
   evaluated. This is the trust-anchor mitigation in action.
7. Forged bundle, anchor including only the attacker key_id: passes,
   anchor evaluated. This documents that a misconfigured anchor does not
   provide assurance: trust anchor is necessary but not sufficient;
   operators MUST curate the anchor.

### 13.5 Constitution Signable Vectors (SAN-490)

`fixtures/constitution-signable-vectors.json` defines the cross-SDK byte-equal
contract for `constitution_to_signable_dict`'s output, with focus on
`must_escalate.target` null-handling. Conformant SDKs MUST, for every vector,
parse `input_constitution`, run their canonical signable serialization, and
produce `expected_signable_canonical_json` byte-for-byte.

`expected_signable_sha256` is the lowercase 64-hex SHA-256 of
`expected_signable_canonical_json` and serves as a fast cross-check.

The five required vectors cover: no optional fields on target (the SAN-490
canonical bug case), url-only, handler-only, null target, and all fields.

See Section 6.9 for the canonical form definition.

### 13.6 Constitution Signable Vectors v2 (SAN-492)

`fixtures/constitution-signable-vectors-v2.json` defines the cross-SDK
byte-equal contract for the v2 unified canonical form. Conformant SDKs MUST,
for every vector, parse `input_constitution`, compute v2 canonical bytes via
their canonicalization pipeline (`signing_version=2`), and produce
`expected_signable_canonical_json` byte-for-byte. `expected_signable_sha256`
cross-checks.

The v1 vectors at `fixtures/constitution-signable-vectors.json` (Section 13.5,
SAN-490) remain valid for verifying v1 canonicalization paths. v1 and v2
vectors are independent; SDKs supporting both versions MUST pass both vector
suites.

---

## 14. AARM Conformance and Mapping

This section documents Sanna Protocol's conformance to the Agentic Action Risk Management (AARM) reference model and maps Sanna's runtime governance primitives to AARM requirements R1-R9.

### 14.1 Conformance claim

Sanna Protocol v1.5 implements AARM Core (R1-R6) conformance, mechanically verifiable via the `sanna-verify aarm` tool.

Manifest implements the Composition layer (GCD reference model Layer 3) that AARM v1.0 does not address. R7 (semantic distance) and R9 (JIT credentials) are addressed in future protocol versions.

Sanna receipts exceed AARM R5 on three axes:
- Offline third-party verifiability via Ed25519 + Sanna Canonical JSON (Section 3.1, [RFC8785]-derived) + 21-field fingerprint (cv=10)
- Hash-chained `parent_receipts` for cross-receipt integrity
- Model-identity binding (`agent_model`, `agent_model_provider`, `agent_model_version` fields)

Sanna exceeds AARM R6 by enforcing operator/agent credential isolation: agent credentials cannot access governance metadata about their own suppression.

If a future AARM version addresses the Composition layer, Sanna will revisit this framing for alignment.

### 14.2 Decision-enum mapping (R4)

Sanna's authority decision enum maps to AARM R4 as follows:

| Sanna authority | AARM R4 |
|-----------------|---------|
| `can_execute` | ALLOW |
| `cannot_execute` | DENY |
| `must_escalate` | STEP_UP |
| `modify_with_constraints` | MODIFY |
| `defer_pending_context` | DEFER |

STEP_UP fulfillment is observable across receipt PAIRS: an `enforcement.action="escalated"` receipt chains to a downstream approval receipt via `parent_receipts`. The `sanna-verify aarm` tool evaluates both as a pair to confirm STEP_UP completion.

MODIFY decisions record three additional fields inside `authority_decisions[i]`: `tool_input_original`, `tool_input_transformed`, and `transformations_applied` (an array of `{type, target_field, rationale}` descriptors). Without these fields, a MODIFY receipt cannot reconstruct the agent's original intent and is non-conformant.

### 14.3 Receipt-field mapping (R5)

AARM R5 binds action / context / decision / outcome / timestamp / identity. Sanna receipts bind these via:

| AARM R5 axis | Sanna receipt fields |
|--------------|----------------------|
| Action | `tool_name`, `inputs.query`, `inputs.context` |
| Context | `reasoning_hash`, `context_limitation`, `extensions.com.sanna.gateway.action.tool` |
| Decision | `enforcement.action`, `authority_decisions[*].decision` |
| Outcome | `status`, `outputs.response` |
| Timestamp | `timestamp` |
| Identity | `agent_identity` (cv>=10), `constitution_ref`, `agent_model*`, `tool_name` |

Sanna receipts ALSO carry `receipt_signature` (Ed25519), `full_fingerprint` (21-field at cv=10), `parent_receipts` (chain integrity), and content hashes (`context_hash`, `output_hash`). These exceed AARM R5's bare requirement.

When `content_mode="redacted"`, the verifier accepts redaction markers in `inputs` / `outputs` / `extensions`. Cryptographic integrity (fingerprint + signature) is the conformance test, not visible content presence.

### 14.4 Manifest as AARM Layer 3 (Composition)

AARM v1.0 has no concept of session manifest, capability surface delivery, pre-execution authority filtering, or escalation_visibility. Manifest fills this gap.

A Sanna `session_manifest` receipt declares the gateway's intended capability surface for a session: which tools the agent can see, which require escalation, which are suppressed entirely. Manifest is the GCD reference model's Layer 3 (Composition) -- the layer between AARM's R1-R6 runtime authorities and the agent's capability discovery.

Manifest does not modify or extend AARM. It documents a layer AARM is silent on.

### 14.5 Gap acknowledgment (R7 and R9)

R7 (semantic distance / intent drift): Sanna does not implement R7 in v1.5. The capability is targeted in a future protocol version.

R9 (JIT scoped credentials): R9 sits at the entitlement layer (GCD Layer 2). Sanna addresses this in the cloud surface (Phase 4 work), not in the protocol-level SDK. R9 is out of v1.5 protocol scope.

### 14.6 R6 conformance: full at cv=10

The `agent_identity` field at cv=10 (Section 2.19) binds the receipt to the identity layers required for full R6 conformance: agent session (`agent_session_id`, REQUIRED), human principal (`human_principal`), service account (`service_account`), role, and privilege scope. cv=9 legacy receipts that lack `agent_identity` indicate partial R6 conformance only and emit a `CV9_LEGACY:`-prefixed warning during verification (Section 2.19; SAN-371).

### 14.7 R8 telemetry export

R8 requires structured telemetry export to security observability tooling. Sanna receipts are JSON-serialized over HTTPS via the cloud sink (`CloudHTTPSink`). The schema is documented in `receipt.schema.json`. SIEM-vendor integrations (Splunk, Datadog, Elastic) are customer-deployment configuration concerns; the protocol provides the wire format.

### 14.8 Exceedances over AARM v1.0

Sanna implements requirements that AARM v1.0 does not enumerate:

- **Operator/agent credential isolation** (PRD AC-5): a SOC 2 CC6.1 / ISO 42001 access-control exceedance over R6.
- **Static composition** (G1 D10): pre-execution capability filtering at session start; consistent with the R9 JIT-credentials gap.
- **Hash-chained `parent_receipts`** (Section 2.10): cross-receipt integrity beyond R5's per-receipt scope.
- **Offline third-party verifiability** (Section 5): Ed25519 signatures + Sanna Canonical JSON (Section 3.1, [RFC8785]-derived) allow auditors to verify receipts without contacting Sanna infrastructure.

These are normative requirements within the Sanna Protocol; they are exceedances when measured against AARM v1.0.

### 14.9 How to verify AARM conformance

Both Sanna SDKs ship a CLI that mechanically verifies AARM Core (R1-R6) conformance on a receipt set. Invocations differ slightly between SDKs due to per-language CLI conventions; verdict semantics are byte-equal.

**Python (`sanna` PyPI package):**

```bash
sanna-verify aarm <receipt-files-glob> [--format json|human] [--public-key <pub-key-path>] [--output <file>]
```

**TypeScript (`@sanna-ai/cli` npm package):**

```bash
sanna verify-aarm <receipt-files-glob> [--format json|human] [--public-key <pub-key-path>] [--output <file>]
```

Both invocations produce structurally identical reports for the same receipt set (modulo a `generated_at` timestamp).

**Output format (JSON):**

```json
{
  "aggregate_status": "PASS" | "FAIL" | "PARTIAL",
  "receipt_count": 3,
  "generated_at": "2026-05-02T10:30:00+00:00",
  "checks": [
    {
      "requirement": "R1",
      "name": "Pre-Execution Interception",
      "status": "PASS" | "FAIL" | "PARTIAL" | "N/A",
      "message": "...",
      "evidence": []
    },
    ...
  ]
}
```

**Aggregate status semantics:**

- `PASS`: all six R1-R6 checks return PASS or N/A.
- `PARTIAL`: at least one check returned PARTIAL; no check returned FAIL. Typically indicates the receipt set contains cv=9 legacy receipts (R6 PARTIAL) alongside cv=10 receipts.
- `FAIL`: at least one check returned FAIL. The set is non-conformant; specific failures are listed in `checks[].evidence`.

**Per-requirement check semantics:**

| Requirement | Check | PASS condition | FAIL condition | PARTIAL condition |
|---|---|---|---|---|
| R1 | Pre-Execution Interception | Every `invocation_*` receipt has `enforcement_surface` in `{middleware, gateway, cli_interceptor, http_interceptor, mixed}` | Any invocation receipt missing or with invalid `enforcement_surface` | -- |
| R2 | Context Accumulation | All `parent_receipts` references resolve within the receipt set | Any `parent_receipts` entry references a fingerprint not in the set | -- |
| R3 | Policy Evaluation | Every governance receipt has `constitution_ref.policy_hash` | Any governance receipt missing `policy_hash` | N/A if no governance receipts in set |
| R4 | Five Authorization Decisions | All `decision` values in `{ALLOW, DENY, STEP_UP, MODIFY, DEFER}` AND every `enforcement.action="escalated"` receipt chains to a downstream resolution receipt | Invalid decision value OR orphaned STEP_UP receipt with no resolution | -- |
| R5 | Tamper-Evident Receipts | Every receipt's fingerprint validates; signatures validate when public key provided. Redacted-content receipts pass when fingerprint is intact (cryptographic integrity is the conformance test) | Fingerprint or signature mismatch | -- |
| R6 | Identity Binding | All cv=10 receipts have `agent_identity.agent_session_id` | Any cv=10 receipt missing `agent_identity` | Set contains only cv<=9 receipts (legacy partial R6) OR mixes cv=9 and cv=10 receipts |

**Exit codes:**

- `0`: aggregate PASS or PARTIAL (verifier ran successfully)
- `1`: aggregate FAIL (one or more checks failed)
- `2`: file load error (glob expansion failed, file unreadable, JSON parse error)
- `3`: internal error (verifier crashed, public key load failed)

**Cross-SDK verdict parity:**

Python and TypeScript verifiers produce byte-equal `aggregate_status` and per-check `status` for identical receipt sets (cross-language test in sanna-ts validates this against the Python reference output). Audit consumers can use either SDK interchangeably; the verdict is the same.

**Example (informative) -- verifying a receipt set:**

```bash
# Python
sanna-verify aarm 'receipts/*.json' --format json --output report.json
echo "Exit code: $?"

# TypeScript
sanna verify-aarm 'receipts/*.json' --format json --output report.json
echo "Exit code: $?"
```

A PASS exit code (0) means the receipt set is AARM Core conformant. A PARTIAL exit code (also 0) means the set is conformant for the cv=10 receipts in it but contains cv=9 legacy receipts that only bind partial R6 identity. A FAIL exit code (1) means the verifier rejected the set; investigate `checks[].evidence` for the specific failures.

### 14.10 References

- AARM v1.0 (arxiv 2602.09433 v1)
- Section 2.19: `agent_identity` field
- Section 4.1: fingerprint formula (cv-aware dispatch)
- Section 4.4: cv-dispatched generator and verifier rules
- Section 13: Conformance Requirements (generator, verifier, legacy receipt handling)
- `sanna-verify aarm` tool: implements mechanical verification of this section's claims (SAN-368)

---

## 15. Version History

| Spec Version | Tool Version | Changes |
|-------------|-------------|---------|
| 1.0 | 0.13.0 | Initial specification. Field renames: `schema_version` to `spec_version`, `trace_id` to `correlation_id`, `coherence_status` to `status`, `halt_event` to `enforcement`. Added `full_fingerprint`. UUID v4 receipt IDs. Full 64-hex content hashes. 12-field fingerprint formula. Custom evaluator fail-closed default. |
| 1.0.1 | 0.13.0 | 28 precision fixes from cross-platform security review. Key ID uses raw Ed25519 bytes (not DER). NFC normalization documented. Float rejection in signing contexts. hash_text default truncation corrected to 64. Status computation handles all severity levels. Receipt Triad hashing byte-precise. HMAC token format documented. Threat model added. Schemas for authority_decisions, escalation_events, source_trust_evaluations, identity_verification documented. Key file encoding specified. correlation_id pipe constraint. checks_hash ordering and null key rules. |
| 1.0.2 | 0.13.2 | 7 cross-platform review fixes. Redaction Marker schema (Section 2.11): marker structure, original_hash computation, pre-existing marker injection guard, file naming convention, hash recomputation rules. Authority Name Normalization algorithm (Appendix D): NFKC + camelCase splitting + separator normalization + casefold + dot-join, with 16 test vectors, matching semantics, and separatorless fallback. HMAC token binding corrections (Section 8.2): `esc_` prefix on escalation IDs, Python-default separators for args_digest (not Sanna Canonical JSON), original tool name (not normalized). Canonical JSON cross-language guidance (Section 3.1): Go HTML-escaping warning, float rejection clarified for Go/Rust number parsing. Base64 pinned to [RFC4648] standard with padding (Section 5.1), whitespace stripping scope clarified. Exit code accumulation rule: highest-priority code wins (Section 9.2). |
| 1.1.0 | 0.13.7 | **Breaking change:** Fingerprint formula expanded from 12 fields to 14 fields. No backward compatibility with 12-field formula. New first-class fields: `parent_receipts` (receipt chaining, fingerprint field 13), `workflow_id` (workflow grouping, fingerprint field 14). New metadata fields: `content_mode`, `content_mode_source` (Cloud content handling, NOT in fingerprint). `checks_version` incremented to `"6"`. Gateway extension namespace (`com.sanna.gateway`) documented (Appendix E). Canonical YAML hash specification (Appendix F). 1,000+ cross-language canonicalization test vectors. Golden receipts regenerated for 14-field formula. |
| 1.2.0 | 1.0.0 | **Fingerprint formula correction:** Section 4.1 corrected to match reference implementations (sanna v1.0.0, sanna-ts v1.0.2). Not a breaking change. **Multi-surface governance:** `event_type` field (9 values), `context_limitation` field (5 values). Receipt Triad for CLI boundary (Section 7.6) and API boundary (Section 7.7). Constitution blocks: `cli_permissions`, `api_permissions`. Multi-surface test vectors. **NOTE: v1.2 was never released in SDK form. Any receipt claiming `spec_version="1.2"` is spurious and MUST be treated as such by verifiers. SDKs skip directly from "1.1" to "1.3".** |
| 1.3.0 | 1.1.0 | **Two new required top-level fields:** `enforcement_surface` (enum: `middleware`, `gateway`, `cli_interceptor`, `http_interceptor`) and `invariants_scope` (enum: `full`, `authority_only`, `limited`, `none`). Both participate in fingerprint computation (fields 15 and 16). **Status derivation mapping (normative):** when `invariants_scope` is `authority_only` or `none`, `status` MUST be derived from `enforcement.action` (halted -> FAIL, warned -> WARN, allowed -> PASS, escalated -> WARN). **Cross-field consistency rule (normative):** verifiers MUST assert `status` matches `enforcement.action` per the derivation mapping; mismatch is a verification error indicating compromised receipt integrity. **`checks_version` incremented to `"8"`**, fingerprint formula expanded from 14 to 16 fields. **JSON Schema `$id` bumped to `receipt/v1.3.json`.** Architectural asymmetry note for C1-C5 invocation across Python vs TypeScript SDKs documented (non-normative, Section 2.16.4). |
| 1.4.0 | 1.4.0 | **New required field `tool_name`** (required at cv>=9): enum `"sanna"` \| `"sanna-ts"`. Separates SDK identity from SDK version -- `tool_version` stays bare semver; `tool_name` is a registered enum. Third-party SDKs register values via spec PR. Participates in fingerprint (field 17). **New optional agent-model fields** `agent_model`, `agent_model_provider`, `agent_model_version` (all string or null): capture the LLM model running when the receipt was generated. Nullable for explicit opt-out; absent = not captured. Tri-valued absent/null/string semantics are normative (Section 2.18.4); aggregators MUST NOT conflate absent with null. Participate in fingerprint at fields 18-20 (EMPTY_HASH for null or absent). **`checks_version` incremented to `"9"`**, fingerprint formula expanded from 16 to 20 fields. **JSON Schema `$id` bumped to `receipt/v1.4.json`.** **Section 13 rewritten** to describe cv-based dispatch for both generators and verifiers (closes stale 14-field reference -- Codex F-013). SAN-222. |
| 1.5.0 | 1.5.0 | **New required field `agent_identity`** at cv=10 (Section 2.19): binds the receipt to AARM R6 identity layers (`agent_session_id` REQUIRED; `human_principal`, `service_account`, `role`, `privilege_scope` OPTIONAL). Participates in fingerprint at field 21 (`agent_identity_hash = hash_obj(agent_identity)`). **`checks_version` incremented to `"10"`**, fingerprint formula expanded from 20 to 21 fields. **JSON Schema `$id` bumped to `receipt/v1.5.json`**. **MODIFY decision parameter recording** (Section 2.7): `tool_input_original`, `tool_input_transformed`, `transformations_applied` recorded inside `authority_decisions[i]` for `modify_with_constraints` decisions (no fingerprint formula change; per-decision fields hash via `authority_hash`). **CV9_LEGACY-prefixed verifier warning** for cv=9 receipts (partial R6 conformance only; receipts remain valid). **New Section 14 "AARM Conformance and Mapping"**: public conformance claim text, decision-enum mapping (Sanna<->AARM R4), receipt-field mapping (R5), Manifest framing as Layer 3 (Composition), R7/R9 gap acknowledgment, R5/R6 exceedances. SAN-204, SAN-369, SAN-370, SAN-371, SAN-361. |
| 1.5.0 | 1.5.0 | **Additive fields within v1.5 (SAN-647):** optional `enforcement.halt_reason` (enum: `constitution_revoked`, `constitution_status_unavailable`) and optional `enforcement.constitution_status_evidence` (constitution_policy_hash, version, status_observed enum, status_checked_at, status_etag, activated_at, revoked_at). Signature-protected; not in fingerprint (checks_version unchanged; SDK fingerprint contributors unchanged). New Section 2.23 "Constitution Status Evidence" with 60-second freshness rule for the constitution_revoked path and CFC-C hash-equality binding rule. Section 4.6 extended with CFC-A, CFC-B, CFC-C, CFC-D cross-field consistency rules (CFC-A, CFC-B, CFC-D encoded in schema; CFC-C verifier-side only). New Appendix H "Constitution Status Endpoint Contract." Unblocks SAN-568. |
| 1.5.0 (errata A) | -- | **1.5.0-errata-A (no SPEC_VERSION / CHECKS_VERSION change):** Section 3.1 corrected: Sanna Canonical JSON sorts keys by UTF-8 bytes, NOT the [RFC8785] Section 3.2.3 UTF-16 code-unit order (new Section 3.1.1). The rule is unchanged; only the attribution was wrong. Section 3.2 documents the +/-(2^53 - 1) portable writer range as the reference SDK 1.6 writer admission rule and non-normative portability guidance; it adds no protocol requirement, and verifier acceptance and original signatures of existing receipts are unchanged. Section 7.2 restates the gateway input digest properties and adds `fixtures/gateway-input-digest-vectors.json`. Section 3.1.1 cites `fixtures/receipt-key-order/` as a signed ordering example. Section 7.6 attribution corrected. Section 13.1 item 12 added. The 21-field cv=10 fingerprint formula, field order, and `checks_version` dispatch are unchanged. See CHANGELOG `[1.5.0-errata-A]`. |

---

## 16. References

### 16.1 Normative References

[RFC2119]  Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, DOI 10.17487/RFC2119, March 1997, <https://www.rfc-editor.org/info/rfc2119>.

[RFC4122]  Leach, P., Mealling, M., and R. Salz, "A Universally Unique IDentifier (UUID) URN Namespace", RFC 4122, DOI 10.17487/RFC4122, July 2005, <https://www.rfc-editor.org/info/rfc4122>.

[RFC4648]  Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648, DOI 10.17487/RFC4648, October 2006, <https://www.rfc-editor.org/info/rfc4648>.

[RFC8032]  Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital Signature Algorithm (EdDSA)", RFC 8032, DOI 10.17487/RFC8032, January 2017, <https://www.rfc-editor.org/info/rfc8032>.

[RFC8174]  Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, DOI 10.17487/RFC8174, May 2017, <https://www.rfc-editor.org/info/rfc8174>.

[RFC8785]  Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization Scheme (JCS)", RFC 8785, DOI 10.17487/RFC8785, June 2020, <https://www.rfc-editor.org/info/rfc8785>.

[UAX15]    Davis, M. and K. Whistler, "Unicode Normalization Forms", Unicode Standard Annex #15, Unicode Consortium, <https://www.unicode.org/reports/tr15/>.

[ISO8601]  International Organization for Standardization, "Date and time -- Representations for information interchange", ISO 8601:2019, 2019, <https://www.iso.org/standard/70907.html>.

[JSONSchema2020-12]  JSON Schema Working Group, "JSON Schema Specification: 2020-12 Draft", <https://json-schema.org/draft/2020-12/json-schema-core.html>.

### 16.2 Informative References

[AARM]     "Agentic Action Risk Management v1.0", arXiv:2602.09433v1, <https://arxiv.org/abs/2602.09433>.

[ISO42001] International Organization for Standardization, "Information technology -- Artificial intelligence -- Management system", ISO/IEC 42001:2023, 2023, <https://www.iso.org/standard/81230.html>.

---

## Appendix A: Field Migration from Legacy

| Legacy Field | v1.0 Field |
|-------------|-----------|
| `schema_version` | `spec_version` |
| `trace_id` | `correlation_id` |
| `coherence_status` | `status` |
| `halt_event` | `enforcement` |
| (none) | `full_fingerprint` (new) |

Legacy receipts (those with `schema_version` instead of `spec_version`)
are not valid against the v1.0 schema. Verifiers MAY implement backward
compatibility by detecting legacy field names and applying the mapping
above before validation.

## Appendix B: Enforcement Action Mapping

| Receipt status | `enforcement.action` | Meaning |
|----------------|----------------------|---------|
| FAIL (critical/high check failed) | `halted` | Execution blocked, output suppressed |
| WARN (warning/medium/low check failed) | `warned` | Execution continued, warning logged |
| PASS (all checks pass) | `allowed` | Execution continued normally |
| -- (`must_escalate` policy) | `escalated` | Execution deferred pending human approval |

The `enforcement.action` field records the action taken by the
governance system. The mapping above describes the typical
correspondence between receipt status and enforcement action. Note that
`escalated` is a policy-driven action that occurs before check
evaluation and is independent of the receipt status.

The enforcement action is determined by the per-check
`enforcement_level` (from the constitution invariant), not the
receipt-level `status`. When multiple checks fail at different
enforcement levels, the most severe enforcement wins:
`halt` > `warn` > `log`. A single check with `enforcement_level =
"halt"` and `passed = false` produces `enforcement.action = "halted"`
regardless of other checks' results.

## Appendix C: Schema References

- Receipt schema: `spec/receipt.schema.json`
- Constitution schema: `spec/constitution.schema.json`
- Golden test vectors: `golden/receipts/v13_*.json`

## Appendix D: Authority Name Normalization

When matching tool/action names against constitution authority
boundaries (`can_execute`, `cannot_execute`, `must_escalate`),
implementations MUST normalize both the action name and the pattern
before comparison. This ensures that stylistic differences in naming
conventions (camelCase, snake_case, kebab-case, etc.) do not cause
false negatives or false positives in authority evaluation.

### D.1 Normalization Algorithm

Given an input name string, produce a normalized form by applying
the following steps in order:

1. **NFKC normalize:** Apply Unicode NFKC normalization (UAX #15)
   to decompose compatibility characters. This collapses fullwidth
   characters (e.g., fullwidth `Ｆ` U+FF26 becomes `F` U+0046),
   ligatures, and other compatibility equivalents into their
   canonical forms.

2. **Split camelCase:** Insert word boundaries at the following
   transitions:
   - **Lowercase to uppercase:** `deleteFile` becomes
     `delete|File`
   - **Letter to digit:** `tool2use` becomes `tool|2|use`
   - **Digit to letter:** `2fast` becomes `2|fast`
   - **Uppercase run before lowercase:** `HTTPSClient` becomes
     `HTTPS|Client`. Specifically, when a run of two or more
     uppercase letters is followed by an uppercase letter and then
     a lowercase letter, the boundary is placed before the last
     uppercase letter in the run.

   In regex terms (applied sequentially):
   ```
   s/([a-z])([A-Z])/\1 \2/g          # lowercase→uppercase
   s/([A-Z]+)([A-Z][a-z])/\1 \2/g    # uppercase run→uppercase+lowercase
   s/([a-zA-Z])(\d)/\1 \2/g          # letter→digit
   s/(\d)([a-zA-Z])/\1 \2/g          # digit→letter
   ```

3. **Split on separators:** Split on the character class
   `[_\-./:\\@]+` (underscore, hyphen, dot, slash, colon, backslash, at-sign).
   One or more consecutive separator characters produce a single
   split. In practice, this is implemented by replacing all
   separator runs with a single space.

4. **Casefold:** Apply Unicode casefold to all tokens. Casefold is
   NOT the same as lowercasing -- it handles special cases like
   German eszett (`ß` casefolds to `ss`). In Python, this is
   `str.casefold()`. In Go, use `strings.ToLower()` (which is
   sufficient for ASCII tool names) or a full Unicode casefold
   library. In Rust, use `.to_lowercase()` on `&str`.

5. **Join:** Strip leading and trailing whitespace from the result,
   then replace all runs of internal whitespace with a single `.`
   (dot) separator. The result is the normalized form.

### D.2 Test Vectors

| Input | Normalized |
|-------|-----------|
| `deleteFile` | `delete.file` |
| `delete_file` | `delete.file` |
| `delete-file` | `delete.file` |
| `DELETE_FILE` | `delete.file` |
| `HTTPSClient` | `https.client` |
| `tool2use` | `tool.2.use` |
| `deleteＦile` | `delete.file` |
| `XMLParser` | `xml.parser` |
| `API-patch-page` | `api.patch.page` |
| `file2delete` | `file.2.delete` |
| `2ndFile` | `2nd.file` |
| `send_email` | `send.email` |
| `send.email` | `send.email` |
| `send/email` | `send.email` |
| `send:email` | `send.email` |
| `send@email` | `send.email` |

Note: `deleteＦile` contains fullwidth `Ｆ` (U+FF26) which NFKC
normalizes to ASCII `F` (U+0046) before camelCase splitting.

### D.3 Matching Semantics

After normalizing both the action name `a` and the pattern `p`,
a match is determined as follows:

1. **Non-glob branch (no `*` in pattern):** If `p` contains no `*`
   character, then `a` matches `p` iff `p == a` (exact equality after
   normalization). Additionally, if no exact match is found,
   implementations MUST apply the **separatorless fallback**: strip all
   `.` characters from both `a` and `p` (producing `a_stripped` and
   `p_stripped`), then check `a_stripped == p_stripped` (exact equality
   after stripping). The separatorless fallback compensates for edge
   cases where separator placement differs between the action name and
   the pattern, but it is an exact comparison -- it is NOT substring
   containment.

2. **Glob branch (one or more `*` in pattern):** If `p` contains one
   or more `*` characters, then `a` matches `p` iff the full normalized
   action string matches `p` as a shell-style glob. Matching rules:
   - `*` matches zero or more characters (any characters, including `.`).
   - Matching is **anchored at both ends** -- the entire action string
     must match the pattern, not just a substring of it.
   - Only `*` is a recognized glob metacharacter. The characters `?`,
     `[`, `]`, `{`, `}`, and `\` have no special meaning and are
     matched literally.
   - `**` is treated as two consecutive `*` wildcards; it is NOT a
     recursive wildcard and behaves identically to a single `*`.
   - Implementations SHOULD convert the glob pattern to a regex by:
     (a) escaping all regex metacharacters except `*`, then
     (b) replacing each run of one or more `*` with `.*`, then
     (c) anchoring with `^` and `$`.
   - The separatorless fallback does NOT apply in the glob branch.

3. **Empty name rejection:** Empty action names (empty string or
   whitespace-only) MUST NOT match any pattern. Implementations
   MUST return "no match" (not "match") for empty actions, even
   if the pattern is `*`.

4. **Empty pattern rejection:** Empty patterns (empty string or
   whitespace-only) MUST NOT match any action. An empty pattern
   in a constitution's authority boundaries is an invalid
   constitution and SHOULD be rejected at load time.

### D.4 Match Examples (normative)

#### Exact matches (no glob)

| Action | Pattern | Normalized action | Normalized pattern | Match? | Reason |
|--------|---------|-------------------|--------------------|--------|--------|
| `deleteFile` | `delete_file` | `delete.file` | `delete.file` | Yes | Both normalize to `delete.file`; exact match |
| `delete-file` | `DELETE_FILE` | `delete.file` | `delete.file` | Yes | Case and separator differences collapse in normalization |
| `HTTPSClient` | `https_client` | `https.client` | `https.client` | Yes | camelCase abbreviation expands correctly |
| `send_email` | `sendEmail` | `send.email` | `send.email` | Yes | snake_case and camelCase normalize identically |

#### Exact non-matches (substring does NOT match)

| Action | Pattern | Normalized action | Normalized pattern | Match? | Reason |
|--------|---------|-------------------|--------------------|--------|--------|
| `delete_user` | `delete` | `delete.user` | `delete` | **No** | `delete` != `delete.user`; substring is not a match |
| `bread` | `read` | `bread` | `read` | **No** | F-005 repro: `read` != `bread`; exact only, no substring |
| `API-patch-page` | `patch` | `api.patch.page` | `patch` | **No** | `patch` != `api.patch.page`; partial word is not a match without glob |
| `deleteFile` | `createFile` | `delete.file` | `create.file` | **No** | Normalized strings are not equal |

#### Glob matches

| Action | Pattern | Match? | Reason |
|--------|---------|--------|--------|
| `read_user_profile` | `read_*` | Yes | `read.user.profile` matches glob `read.*` |
| `user_delete` | `*_delete` | Yes | `user.delete` matches glob `*.delete` |
| `anything` | `*` | Yes | `*` matches any non-empty string |
| `user_delete_file` | `*delete*` | Yes | `user.delete.file` matches glob `*delete*` |

#### Glob non-matches

| Action | Pattern | Match? | Reason |
|--------|---------|--------|--------|
| `read` | `read_*` | **No** | `read` does not satisfy `read.*` (requires at least one char after `read.`) |
| `delete_user` | `read_*` | **No** | `delete.user` does not start with `read.` |

#### Separatorless fallback (non-glob only)

| Action | Pattern | Stripped action | Stripped pattern | Match? | Reason |
|--------|---------|-----------------|------------------|--------|--------|
| `file_delete` | `filedelete` | `filedelete` | `filedelete` | Yes | Fallback: stripped forms are equal |
| `send-email` | `sendemail` | `sendemail` | `sendemail` | Yes | Fallback: stripped forms are equal |

#### Empty and degenerate cases

| Action | Pattern | Match? | Reason |
|--------|---------|--------|--------|
| `` (empty) | `delete` | **No** | Empty action is always rejected |
| `delete` | `` (empty) | **No** | Empty pattern is always rejected |
| `` (empty) | `*` | **No** | Even `*` does not match an empty action |

### D.5 Relationship to Gateway Policy Cascade

Authority name normalization applies at step 3 of the gateway policy
cascade (Section 8 of the main specification, and as described in the
reference implementation's gateway documentation):

1. **Per-tool override:** Exact match on the ORIGINAL (unprefixed)
   tool name from the gateway config `tools:` map. No normalization
   is applied at this step.
2. **Server default_policy:** The `default_policy` field on the
   downstream server entry. No name matching is involved.
3. **Constitution authority boundaries:** `evaluate_authority()` uses
   the normalization algorithm described in this appendix for
   exact-or-glob matching against `cannot_execute`,
   `must_escalate`, and `can_execute` lists.

Per-tool overrides use exact string matching on the original tool name
because the config author controls both the tool name and the override
entry. Constitution authority boundaries use normalized exact-or-glob
matching because the constitution author may not know the exact tool
naming convention of every downstream server; glob patterns (with `*`)
are available when broad-match behavior is needed.

## Appendix E: Gateway Extension Namespace (`com.sanna.gateway`)

The `com.sanna.gateway` extension namespace is used by the Python and
TypeScript gateway implementations to store gateway-specific metadata
in the `extensions` field of receipts. These fields are **extensions**,
not first-class protocol fields. They are documented here for
interoperability across implementations.

Verifiers MUST ignore unknown extensions per the protocol rule in
Section 2.2. The fields below are OPTIONAL -- their absence does not
invalidate a receipt.

### E.1 Standard Gateway Extension Fields

| Field | Type | Description |
|-------|------|-------------|
| `gateway_id` | string | Identifier of the gateway instance that generated this receipt |
| `server_name` | string | Name of the downstream MCP server |
| `tool_name` | string | Original (unprefixed) tool name on the downstream server |
| `tool_name_prefixed` | string | Gateway-prefixed tool name (e.g., `notion_API-patch-page`) |
| `arguments_hash` | string | SHA-256 hex of the tool call arguments (Python-default separators) |
| `gateway_version` | string | Semver of the gateway implementation |

### E.2 Escalation Extension Fields

Present on escalation and resolution receipts (see Section 8.1):

| Field | Type | Present In | Description |
|-------|------|-----------|-------------|
| `escalation_id` | string | Escalation receipt | Unique escalation ID (`esc_` + 32 hex) |
| `escalation_receipt_id` | string | Resolution receipt | `receipt_id` of the original escalation receipt |
| `escalation_action` | string | Resolution receipt | `"approved"` or `"denied"` |

### E.3 Receipt Triad Extension Fields

These fields extend the first-class Receipt Triad (Section 7) with
gateway-specific context:

| Field | Type | Description |
|-------|------|-------------|
| `input_hash` | string | SHA-256 of `{"tool": tool_name, "args": args_without_justification}` |
| `reasoning_hash` | string | SHA-256 of the agent's `_justification` parameter |
| `action_hash` | string | SHA-256 of the forwarded tool call (equal to `input_hash` at gateway boundary) |
| `assurance` | string | `"full"` or `"partial"` |
| `justification_present` | boolean | Whether the agent provided a `_justification` parameter |
| `justification_evaluated` | boolean | Whether reasoning checks were run on the justification |

### E.4 Content Mode Extension Fields

When `content_mode` (Section 2.14) is set, gateways MAY also include:

| Field | Type | Description |
|-------|------|-------------|
| `content_mode` | string | Mirror of the first-class `content_mode` field |
| `content_mode_source` | string | Mirror of the first-class `content_mode_source` field |
| `content_stripped` | boolean | `true` if inputs/outputs were stripped before persistence |

### E.5 Example (informative)

```json
{
  "extensions": {
    "com.sanna.gateway": {
      "gateway_id": "gw-prod-01",
      "server_name": "notion",
      "tool_name": "API-patch-page",
      "tool_name_prefixed": "notion_API-patch-page",
      "arguments_hash": "a1b2c3d4...",
      "gateway_version": "0.14.0",
      "input_hash": "5f2b9d...",
      "reasoning_hash": "e3b0c4...",
      "action_hash": "5f2b9d...",
      "assurance": "full",
      "justification_present": true,
      "justification_evaluated": true
    }
  }
}
```

Third-party implementations generating gateway-mode receipts SHOULD
use the `com.sanna.gateway` namespace for these fields to ensure
interoperability with Sanna Cloud and verification tooling. Custom
vendor extensions SHOULD use their own reverse-domain namespace
(e.g., `com.example.mygateway`).

## Appendix F: Canonical YAML Hash for Constitutions

When a receipt references a constitution via `constitution_ref`, the
`policy_hash` field links the receipt to a specific constitution
version. This appendix specifies how constitution hashes are computed
for receipt binding.

### F.1 Raw YAML Bytes Hash

The primary constitution hash (`policy_hash`) is the SHA-256 of the
**raw YAML file bytes** after the following normalization:

1. Read the file as raw bytes (do NOT parse YAML first).
2. Decode as UTF-8.
3. Apply `hash_text()` normalization (NFC, line-ending normalization,
   trailing whitespace stripping, leading/trailing strip).
4. The result is the `policy_hash` (64-hex SHA-256, or 16-hex
   truncated for display).

This means `policy_hash` covers the exact text of the constitution,
including comments, formatting, and field ordering. Two YAML files
with identical parsed content but different formatting will produce
different policy hashes.

### F.2 Canonical YAML Hash (Future)

A future version of this specification MAY define a `canonical_yaml_hash`
that normalizes YAML structure before hashing (sorted keys, normalized
whitespace, stripped comments). This would allow semantically identical
constitutions to produce the same hash regardless of formatting.

When defined, `canonical_yaml_hash` would be an additional field in
`constitution_ref`, not a replacement for `policy_hash`. The raw
`policy_hash` remains the authoritative binding because it
unambiguously identifies the exact file that was signed.

### F.3 Constitution Signature vs Policy Hash

| Mechanism | What it covers | Purpose |
|-----------|---------------|---------|
| `policy_hash` | Raw YAML bytes (normalized text) | Receipt-to-constitution binding |
| Constitution signature | Selected YAML fields (canonical JSON) | Tamper detection |

The constitution signature covers a structured subset of the YAML
content (serialized as canonical JSON for signing), while `policy_hash`
covers the full raw text. These serve complementary purposes:
`policy_hash` ensures the receipt references a specific file,
while the signature ensures the file hasn't been tampered with.

## Appendix G: Event Type Naming Convention

This appendix establishes the canonical event type naming convention
defined by the Sanna Protocol and documents the relationship to
alternative naming used in cloud backend systems.

### G.1 Canonical Event Type Names

The protocol-canonical event type values are defined in Section 2.15.1.
All nine values follow the pattern `[surface_]invocation_[outcome]`:

| Canonical event_type | Surface | Outcome |
|----------------------|---------|---------|
| `invocation_allowed` | MCP (gateway) | Permitted |
| `invocation_halted` | MCP (gateway) | Blocked |
| `invocation_escalated` | MCP (gateway) | Escalated |
| `cli_invocation_allowed` | CLI | Permitted |
| `cli_invocation_halted` | CLI | Blocked |
| `cli_invocation_escalated` | CLI | Escalated |
| `api_invocation_allowed` | API | Permitted |
| `api_invocation_halted` | API | Blocked |
| `api_invocation_escalated` | API | Escalated |

These are the values that MUST appear in the `event_type` field of
receipt JSON. SDKs MUST emit these values and MUST NOT emit
alternative naming forms (e.g., `enforcement_allowed`).

### G.2 Cloud-Internal Naming (Non-Canonical)

Cloud backend systems (e.g., the Sanna Cloud ingestion pipeline) MAY
use an internal event type taxonomy that differs from the canonical
receipt `event_type` values. This is acceptable because the cloud
`governance_events.event_type` column is a derived/internal field, not
a copy of the receipt's `event_type` field.

Known cloud-internal event types at the time of writing:

| Cloud event_type | Derived from | Notes |
|------------------|--------------|-------|
| `enforcement_allowed` | `status` = PASS or WARN | Receipt passed governance checks |
| `enforcement_denied` | `status` = FAIL | Receipt failed governance checks |
| `enforcement_halted` | `enforcement.halted` = true | Overrides status-based mapping |
| `enforcement_escalated` | `status` = PARTIAL | Action escalated for approval |
| `constitution_uploaded` | (cloud-only event) | New constitution created |
| `constitution_version_created` | (cloud-only event) | New constitution version |
| `constitution_drift_detected` | (cloud-only event) | Constitution hash mismatch |

**Key differences from canonical naming:**

1. **Prefix:** Cloud uses `enforcement_*`; protocol uses `invocation_*`.
   The cloud prefix reflects the internal concern (enforcement outcome),
   while the protocol prefix reflects the external concern (invocation
   governance).

2. **`enforcement_denied` has no canonical equivalent.** The protocol
   distinguishes `halted` (blocked) from `escalated` (deferred), but does
   not define a `denied` outcome. Cloud maps `status=FAIL` to
   `enforcement_denied`; the corresponding canonical event type would be
   `*_invocation_halted`.

3. **Cloud derives event type from `status`; SDKs set `event_type`
   directly.** The cloud ingestion pipeline currently computes its own
   event type from the receipt's `status` and `enforcement.halted` fields.
   It does not read the receipt's `event_type` field.

4. **Cloud has event types with no receipt equivalent.** Constitution
   lifecycle events (`constitution_uploaded`, `constitution_version_created`,
   `constitution_drift_detected`) are cloud platform events, not receipt
   events. These have no canonical `event_type` value and do not appear
   in receipts.

### G.3 Mapping Convention

When cloud systems ingest receipts that include the canonical
`event_type` field (as multi-surface receipts will), the ingestion
pipeline SHOULD:

1. **Prefer the receipt's `event_type` field** when present and valid.
   This is the authoritative governance event type set by the SDK at
   the point of enforcement.

2. **Fall back to status-based derivation** only when `event_type` is
   absent or null (e.g., library-generated receipts that predate
   multi-surface governance).

3. **Store the canonical value** in the `governance_events.event_type`
   column, OR maintain an explicit mapping table if the cloud-internal
   taxonomy must be preserved for backward compatibility with existing
   alert rules and dashboards.

The recommended mapping from canonical to cloud-internal naming:

| Canonical `event_type` | Cloud `event_type` | Cloud `outcome` |
|------------------------|--------------------|-----------------|
| `invocation_allowed` | `enforcement_allowed` | `allowed` |
| `invocation_halted` | `enforcement_halted` | `halted` |
| `invocation_escalated` | `enforcement_escalated` | `escalated` |
| `cli_invocation_allowed` | `enforcement_allowed` | `allowed` |
| `cli_invocation_halted` | `enforcement_halted` | `halted` |
| `cli_invocation_escalated` | `enforcement_escalated` | `escalated` |
| `api_invocation_allowed` | `enforcement_allowed` | `allowed` |
| `api_invocation_halted` | `enforcement_halted` | `halted` |
| `api_invocation_escalated` | `enforcement_escalated` | `escalated` |

### G.4 Required Cloud Changes (SAN-25)

The following changes are required in the cloud ingestion pipeline to
support multi-surface receipts:

1. **Read receipt `event_type` field** in `receipt_ingestion.py` and
   `event_chain.py`. When present, use it as the authoritative event
   type instead of deriving from `status`.

2. **Add canonical-to-internal mapping** if the cloud retains
   `enforcement_*` naming. Alternatively, migrate the cloud to canonical
   `invocation_*` naming (breaking change for alert rules).

3. **Preserve execution surface** in the governance event record.
   The canonical `event_type` encodes the surface (MCP vs CLI vs API).
   The cloud's `enforcement_*` naming collapses this distinction.
   Consider adding a `surface` column or storing the canonical value
   alongside the internal one.

4. **Deduplicate mapping logic.** The status-to-event_type mapping
   currently exists in both `event_chain.py` and
   `receipt_ingestion.py`. Consolidate into a single function.

5. **Validate event_type values.** The `governance_events.event_type`
   column is an unconstrained TEXT field. Consider adding a CHECK
   constraint or application-level validation.

---

## Appendix H: Constitution Status Endpoint Contract (v1.5+)

This appendix specifies the lightweight HTTP endpoint that SDKs poll
to observe the lifecycle status of a bound constitution. The endpoint
produces the data the SDK uses to populate
`enforcement.constitution_status_evidence` (Section 2.23) when
emitting fail-closed halt receipts.

### H.1 Request

The SDK issues an authenticated request keyed on `constitution_policy_hash`
(SHA-256 hex of the constitution body the SDK has bound) plus the
version. Request transport, auth shape, and exact URL path are
operator-deployment-specific and not normative in this version of the
spec.

### H.2 Response shape

The response is a JSON object with the following fields:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `constitution_policy_hash` | string (SHA-256 hex; 64 lowercase) | YES | The constitution this status describes. Echoes the request value. |
| `version` | string (semver) | YES | The version the SDK queried about. |
| `status` | string enum | YES | Current lifecycle status: `active`, `superseded`, `revoked`, `draft`, `archived`, `rejected`. Verifiers and SDKs MUST accept unknown values with informational warning. |
| `active_version` | string (semver) | NO (nullable) | The currently-active version of the same `constitution_policy_hash` lineage, or null if no version is active. |
| `checked_at` | string (ISO 8601 date-time) | YES | Server-side time of this status check. SDK MUST populate `constitution_status_evidence.status_checked_at` from this value when emitting halt evidence. |
| `cache_ttl_seconds` | integer | YES | The SDK MAY cache this response for at most this many seconds. SDKs SHOULD clamp values below 60 to 60 to prevent server-induced amplification. |
| `status_etag` | string | YES | Opaque token allowing efficient revalidation; the SDK echoes this in `constitution_status_evidence.status_etag`. Operators MAY use server-side etag verification (e.g., HMAC of constitution_policy_hash + version + status + checked_at + server secret) for stronger halt-evidence binding; the construction is implementation-defined. |
| `rebind_policy` | string enum | YES | `require_explicit_rebind` (default for any version that has been revoked) or `auto_track_active` (only when the operator has opted in via constitution config). Verifiers MUST accept unknown values with informational warning. |
| `activated_at` | string (ISO 8601 date-time) | NO (nullable) | When the version became active, as known to the status server. Permits time-window-bounded validation by downstream verifiers. |
| `revoked_at` | string (ISO 8601 date-time) | NO (nullable) | When the version was revoked, as known to the status server. Permits time-window-bounded validation by downstream verifiers. |

### H.3 Status freshness rule cross-reference

Section 2.23.3 specifies that SDKs emitting a halt receipt with
`halt_reason="constitution_revoked"` MUST observe `checked_at` no
older than 60 seconds at signature time. Operators SHOULD set
`cache_ttl_seconds` accordingly.

### H.4 Revocation semantics

`status="revoked"` signals the version has been disabled and SHOULD
not be the basis of new governed actions. SDKs that observe
`status="revoked"` for a bound version SHOULD fail closed on the next
governed operation and SHOULD emit a halt receipt with
`halt_reason="constitution_revoked"` per Section 2.23.

`status="superseded"` signals a newer version exists; the current
version still works until explicit migration. The `rebind_policy`
field tells the SDK whether auto-migration to `active_version` is
permitted.

### H.5 Offline / unavailable semantics

When the SDK cannot reach the status endpoint within the cache TTL
window, it SHOULD fail closed on the next governed operation and
SHOULD emit a halt receipt with
`halt_reason="constitution_status_unavailable"` per Section 2.23. The
freshness rule of Section 2.23.3 does NOT apply to this path.

### H.6 Cross-SDK fixtures

Cross-SDK conformance fixtures for the status endpoint contract are
deferred to the post-beta constitution-revocation fixture family
(separate ticket). The pre-beta minimum is the spec language + receipt
schema validation only.

---

## Acknowledgments

The authors thank early reviewers and implementers of the Sanna
Reasoning Receipt format for feedback on cross-SDK byte parity,
canonicalization edge cases, and constitution policy semantics. The
authors of the Agentic Action Risk Management (AARM) reference model
are acknowledged for the conformance framework that informs Section 14.

Editorial drafting was supported by large language models (Anthropic
Claude). All normative semantics, acceptance criteria, and final
authorship rest with the named author.

Specific external contributors will be acknowledged here after the
initial open-review window completes.

## Authors' Addresses

   Nicholas Allen
   Sanna AI
   Email: nic@sanna.dev
