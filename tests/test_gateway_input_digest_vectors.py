"""1.5.0-errata-A: gateway input digest preimage vectors (spec Sections 3.1, 3.2, 7.2).

Valid-data acceptance tests. They check that the fixture agrees with the
spec's reference canonicalization (Section 3.1 `json.dumps` parameters),
including UTF-8 byte key order, the pinned expected_input_hash digests, and
the portable writer range.
"""
import hashlib
import json
from pathlib import Path

import pytest

FIXTURE = json.loads(
    (Path(__file__).parent.parent / "fixtures" / "gateway-input-digest-vectors.json").read_text(
        encoding="utf-8"
    )
)
VECTORS = FIXTURE["vectors"]
MAX_EXACT_INT = 2**53 - 1

# Independently computed digests, pinned by tool_name in fixture order.
EXPECTED_INPUT_HASHES = {
    "API-post-search": "38165c1a42d1aa6d7c193b81927afeb2569fb83fce22e11e5b5e54f7340cd313",
    "API-patch-page": "7cfa7a90dacb61b5140461eef218c898705211253bc3fa6a643a059bfab0cd85",
    "list-files": "2c68fb0f28f7aa8345af717128492b3bef87285095b65e3ad5339fc6ebf01189",
    "search": "ccdcc4b438a6c1c402b28a475440dfaf02653507cd9c1cc831ee3306d3e7d819",
    "translate": "6571f343aab7951ba990e97eeb584c47e4ec2be0f2404c241ada49f61a4f2f87",
    "query-records": "0d38bdb327fe738c1eb74802e75978a7b576570cd17532bba6616e893cce3c4d",
}


def _canonical(obj) -> str:
    # Sanna Canonical JSON per spec Section 3.1.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _input_obj(vector) -> dict:
    # Spec Section 7.2: remove the top-level _justification key from args.
    args = {k: v for k, v in vector["args"].items() if k != "_justification"}
    return {"tool": vector["tool_name"], "args": args}


def _ints(value):
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _ints(v)
    elif isinstance(value, list):
        for v in value:
            yield from _ints(v)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["description"] for v in VECTORS])
def test_input_obj_shape_and_canonical_bytes(vector):
    input_obj = _input_obj(vector)
    assert input_obj == vector["expected_input_obj"]

    canonical = _canonical(input_obj)
    assert canonical == vector["expected_canonical_json"]
    # Shape: exactly two top-level keys, emitted in sorted order.
    assert list(json.loads(canonical)) == ["args", "tool"]
    assert "_justification" not in json.loads(canonical)["args"]

    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert digest == vector["expected_input_hash"]
    assert digest == EXPECTED_INPUT_HASHES[vector["tool_name"]]


def test_fixture_pins_exactly_the_six_named_vectors_in_order():
    assert [v["tool_name"] for v in VECTORS] == list(EXPECTED_INPUT_HASHES)
    assert [v["expected_input_hash"] for v in VECTORS] == list(EXPECTED_INPUT_HASHES.values())


@pytest.mark.parametrize("vector", VECTORS, ids=[v["description"] for v in VECTORS])
def test_vector_integers_within_portable_writer_range(vector):
    assert all(-MAX_EXACT_INT <= i <= MAX_EXACT_INT for i in _ints(vector["args"]))


def test_key_order_is_utf8_bytes_not_utf16_code_units():
    vector = next(v for v in VECTORS if v.get("rfc8785_key_order_differs"))
    keys = list(vector["expected_input_obj"]["args"])

    assert keys == sorted(keys, key=lambda k: k.encode("utf-8"))
    assert keys != sorted(keys, key=lambda k: k.encode("utf-16-be"))
    assert list(json.loads(vector["expected_canonical_json"])["args"]) == keys
