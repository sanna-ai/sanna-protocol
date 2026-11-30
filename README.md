# Sanna Protocol

The Sanna Protocol defines how an issuer records a governance decision in a signed receipt. The receipt identifies the policy and outcome that the issuer reports. A verifier can check the receipt’s integrity and authenticate its Ed25519 signature using a trusted issuer public key.

## Verify a receipt with Governance 1.6.0

The Python and TypeScript SDKs use protocol version 1.5. Governance 1.6.0 is an opt-in release for readers of individual signed receipts. Install the locked reader in its own environment. [Python release](https://github.com/sanna-ai/sanna/releases/tag/v1.6.0) · [TypeScript release](https://github.com/sanna-ai/sanna-ts/releases/tag/v1.6.0) · [Reader installation guide](https://github.com/sanna-ai/sanna-ts/blob/98b009a7b273b98ecc99636c450f31024648d79f/docs/verifier-first-staging.md#3-building-the-readers)

To try the installed reader with a signed example, run this command from the root of this repository.

```sh
sanna-verify fixtures/receipts/pass-single-check.json --strict --public-key fixtures/keypairs/test-author.pub --format json
```

Both readers return exit code `0` and report `valid: true` for this example. Python also reports `signature_verified: true`. TypeScript includes `"signature"` in `checks_performed`. For live receipts, use the public key your operator has assigned to the issuer. [Verification requirements](spec/sanna-specification-v1.5.md#132-compatible-verifier)

## Repository contents

| Resource | Purpose |
| --- | --- |
| [Protocol specification v1.5](spec/sanna-specification-v1.5.md) | Receipt format, canonical encoding, fingerprints and signature verification |
| [Constitution schema](schemas/constitution.schema.json) and [receipt schema](schemas/receipt.schema.json) | JSON Schema validation |
| [Test fixtures and expected results](fixtures/) | Signed examples, public keys and cross-SDK test vectors |
| [Constitution templates](templates/) | Example policies for developers and operators |
| [HTTP header conventions](http/header-conventions.md) | Headers for exchanging receipts and verification information |
| [Implementer’s guide](docs/implementers-guide.md) | Algorithms and examples for SDK implementers |
| [Protocol comparison](docs/protocol-comparison.md) | Comparison with ORS v0.1 |

## Check a verifier implementation

1. Load the public key for the fixture. The four current receipt examples use `fixtures/keypairs/test-author.pub`.
2. Recompute the content hashes and fingerprints using the receipt’s `checks_version`. Version `"10"` uses 21 fields. The specification lists the field counts for older receipts. [Fingerprint construction](spec/sanna-specification-v1.5.md#4-fingerprint-construction)
3. Compare the results with the [expected fixture hashes](fixtures/golden-hashes.json) and verify the Ed25519 signature.
4. Use the [conformance requirements](spec/sanna-specification-v1.5.md#13-conformance-requirements) to check behavior beyond these examples, including rejection cases.

## Cross-SDK compatibility checks

Every protocol PR is validated against both consumer SDK CI gates that touch
the spec submodule. The `cross-sdk-smoke-python` and `cross-sdk-smoke-typescript`
jobs in `.github/workflows/ci.yml`:

1. Check out sanna-ai/sanna and sanna-ai/sanna-ts at their `main` branches.
2. Override each consumer's `spec/` submodule to point at the protocol PR's
   HEAD via `git fetch origin pull/<N>/head` (works for fork PRs because GitHub
   mirrors all PRs on the upstream).
3. Run each consumer's spec-touching CI gates using the same commands and
   environment that consumer's own CI uses:
   - **sanna-repo**: synchronize the operational schemas with the protocol checkout, run `python -m pytest tests/ -v`, verify the golden receipts with `sanna-verify`, and verify the example constitution with `sanna-sign-constitution`. The test environment sets `SANNA_ALLOW_TEMP_DB=1`.
   - **sanna-ts**: `npm run build`, then `npm test` with
     `SANNA_ALLOW_TEMP_DB=1`.
4. Fail the protocol PR if any gate fails.

The gate catches fixture-shape changes, schema breakage, signing or
canonicalization divergence, and operational schema-mirror drift at protocol
PR time -- before consumer SDKs bump the spec submodule.

### Why it exists

Prior to this gate, protocol changes that broke fixture consumers were only
detected when a consumer SDK's PR opened with the new submodule pin. The lag
window was hours to days. The smoke gate moves detection to protocol PR time.
Tradeoff: protocol PR CI duration increases from ~3 minutes to ~10-15 minutes.

### Failure interpretation

If the smoke gate fails, the failing job's logs identify which consumer broke
and which gate. The protocol PR's content is the suspected cause. If a
consumer's `main` is itself broken (independent of the protocol PR), the smoke
fails as a side effect; fix the consumer's `main` first, then rerun the gate.

### Local reproduction

To reproduce the smoke check locally before opening a PR:

```bash
# In a temp clone of sanna-ai/sanna or sanna-ai/sanna-ts:
cd spec
git fetch origin <your-protocol-pr-sha>
git checkout <your-protocol-pr-sha>
cd ..
# Then run the consumer's test commands (python -m pytest tests/ -v;
# or npm run build && npm test).
```

## Versioning

Protocol versions are independent of SDK versions. Patch versions (1.0.x) are clarifications and new test vectors. Minor versions (1.x.0) add backward-compatible fields. Major versions (x.0.0) are breaking changes to the receipt format, fingerprint algorithm, or signing protocol.

## License

[Apache 2.0](LICENSE)
