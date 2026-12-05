"""Public smoke tests for CT log auditing."""

from __future__ import annotations

import hashlib

import pytest

from ctlogaudit import (
    MMD,
    STAGES,
    accept_entry,
    check_consistency,
    check_entries,
    judge_policy,
    parse_sth,
    profile,
    run_audit,
    verify_sth,
)

NOW = 1_700_000_000
LOG = "log-alpha"
KEYS = {LOG: "key-alpha"}
COUNT = 5


def leaf(index):
    return hashlib.sha256(("leaf|%d" % index).encode("ascii")).hexdigest()


def node(left, right):
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    return node(root(leaves[:split]), root(leaves[split:]))


def sth_signature(log_id, size, root_hash, timestamp, key):
    material = "|".join(("sth", log_id, str(size), root_hash, str(timestamp), key))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def sth(count=COUNT, log_id=LOG, timestamp=NOW - 100, root_hash=None, signature=None):
    leaves = [leaf(index) for index in range(count)]
    digest = (root(leaves) if leaves else "0" * 64) if root_hash is None else root_hash
    return {
        "log_id": log_id,
        "tree_size": count,
        "root_hash": digest,
        "timestamp": timestamp,
        "signature": sth_signature(log_id, count, digest, timestamp, KEYS.get(log_id, "key-omega"))
        if signature is None
        else signature,
    }


def entries(count=COUNT, start=0, timestamp=NOW - 200):
    return [
        {"index": index, "timestamp": timestamp + index, "leaf_hash": leaf(index)}
        for index in range(start, count)
    ]


def audited(count=COUNT):
    state = verify_sth(parse_sth(sth(count)), KEYS)
    for item in entries(count):
        state = accept_entry(state, item)
    return check_entries(state)


def test_profile_and_sth_shape():
    assert profile()["stages"] == list(STAGES)
    assert profile()["mmd"] == MMD and profile()["strict_min_tree"] == 4
    parsed = parse_sth(sth())
    assert parsed["state"] == "sth" and parsed["stages"] == ["sth"]
    assert parsed["tree_size"] == COUNT and parsed["root_hash"] == root([leaf(i) for i in range(COUNT)])
    with pytest.raises(ValueError):
        parse_sth(sth(count=0))
    with pytest.raises(ValueError):
        parse_sth(dict(sth(), extra=1))
    with pytest.raises(ValueError):
        parse_sth(sth(root_hash="0" * 63))
    with pytest.raises(ValueError):
        profile("loose")


def test_sth_signature_material():
    good = verify_sth(parse_sth(sth()), KEYS)
    assert good["state"] == "signature" and good["stages"] == list(STAGES[:2])
    with pytest.raises(ValueError):
        verify_sth(parse_sth(sth(signature=sth()["signature"].upper())), KEYS)
    with pytest.raises(ValueError):
        verify_sth(parse_sth(sth()), {"log-beta": "key-beta"})
    with pytest.raises(ValueError):
        verify_sth(parse_sth(sth()), {})
    other = sth()
    other["root_hash"] = "1" * 64
    other["signature"] = sth_signature(LOG, COUNT, other["root_hash"], NOW - 100, "key-alpha")
    assert verify_sth(parse_sth(other), KEYS)["state"] == "signature"
    stolen = sth(count=COUNT)
    stolen["signature"] = sth_signature(LOG, COUNT, "2" * 64, NOW - 100, "key-alpha")
    with pytest.raises(ValueError):
        verify_sth(parse_sth(stolen), KEYS)


def test_entry_positions_and_timestamps():
    state = verify_sth(parse_sth(sth()), KEYS)
    first = accept_entry(state, entries(1)[0])
    assert first["state"] == "entries" and first["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        accept_entry(first, {"index": 2, "timestamp": NOW - 199, "leaf_hash": leaf(2)})
    backwards = {"index": 1, "timestamp": NOW - 300, "leaf_hash": leaf(1)}
    with pytest.raises(ValueError):
        accept_entry(first, backwards)
    future = {"index": 1, "timestamp": NOW, "leaf_hash": leaf(1)}
    with pytest.raises(ValueError):
        accept_entry(first, future)
    assert accept_entry(first, {"index": 1, "timestamp": NOW - 199, "leaf_hash": leaf(1)})["state"] == "entries"


def test_entry_hashes_and_root():
    state = audited()
    assert state["state"] == "audited"
    with pytest.raises(ValueError):
        accept_entry(
            verify_sth(parse_sth(sth()), KEYS),
            {"index": 0, "timestamp": NOW - 200, "leaf_hash": leaf(0).upper()},
        )
    short = verify_sth(parse_sth(sth()), KEYS)
    for item in entries(4):
        short = accept_entry(short, item)
    with pytest.raises(ValueError):
        check_entries(short)
    damaged = verify_sth(parse_sth(sth()), KEYS)
    for item in entries(COUNT):
        damaged = accept_entry(damaged, dict(item, leaf_hash="0" * 64) if item["index"] == 2 else item)
    with pytest.raises(ValueError):
        check_entries(damaged)


def test_consistency_and_policy():
    state = audited()
    previous = {"tree_size": 3, "root_hash": root([leaf(i) for i in range(3)]), "timestamp": NOW - 500}
    consistent = check_consistency(state, previous)
    assert consistent["state"] == "consistent" and consistent["stages"] == list(STAGES[:4])
    with pytest.raises(ValueError):
        check_consistency(state, dict(previous, root_hash="9" * 64))
    with pytest.raises(ValueError):
        check_consistency(state, dict(previous, tree_size=6))
    judged = judge_policy(consistent, "strict", NOW)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:5])
    assert judge_policy(consistent, "strict", NOW - 100 + MMD)["state"] == "judged"
    with pytest.raises(ValueError):
        judge_policy(consistent, "strict", NOW - 100 + MMD + 1)
    tiny = check_consistency(audited(2), {"tree_size": 0, "root_hash": "", "timestamp": 0})
    with pytest.raises(ValueError):
        judge_policy(tiny, "strict", NOW)
    assert judge_policy(tiny, "relaxed", NOW)["state"] == "judged"
    out = run_audit(sth(), entries(), KEYS, "strict", NOW, previous)
    assert out["state"] == "verdict" and out["stages"] == list(STAGES)
    assert out["entries"] == COUNT and out["log_id"] == LOG
    broken = run_audit(sth(), entries(), KEYS, "strict", NOW, dict(previous, root_hash="9" * 64))
    assert broken["stage"] == "consistency" and broken["stages"] == list(STAGES[:4])
