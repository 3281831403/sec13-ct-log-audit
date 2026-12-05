"""Spec-driven regression tests for the CT log audit pipeline.

These complement test_public.py: every rule from the audit specification is
exercised, including the requirement that the same tree head reaches the same
verdict no matter which audit path (one-shot run_audit vs. staged calls) is
used.
"""

from __future__ import annotations

import hashlib

import pytest

from ctlogaudit import (
    MMD,
    accept_entry,
    check_consistency,
    check_entries,
    judge_policy,
    parse_sth,
    run_audit,
    verify_sth,
)

NOW = 1_700_000_000
LOG = "log-alpha"
KEY = "key-alpha"
KEYS = {LOG: KEY}
COUNT = 6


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


LEAVES = [leaf(i) for i in range(COUNT)]
ROOT = root(LEAVES)
ENTRY_TS = NOW - 1000


def sign(log_id, size, root_hash, timestamp, key=KEY):
    material = "|".join(("sth", log_id, str(size), root_hash, str(timestamp), key))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def make_sth(count=COUNT, root_hash=ROOT, timestamp=NOW - 100, signature=None, **over):
    doc = {
        "log_id": LOG,
        "tree_size": count,
        "root_hash": root_hash,
        "timestamp": timestamp,
        "signature": signature
        if signature is not None
        else sign(LOG, count, root_hash, timestamp),
    }
    doc.update(over)
    return doc


def make_entries(count=COUNT, start=0, timestamp=ENTRY_TS):
    return [
        {"index": i, "timestamp": timestamp + i, "leaf_hash": leaf(i)}
        for i in range(start, count)
    ]


def staged(sth_doc, entries, previous=None, policy="strict", now=NOW):
    state = verify_sth(parse_sth(sth_doc), KEYS)
    if previous is not None:
        state = dict(state)
        state["previous"] = dict(previous)
    for entry in entries:
        state = accept_entry(state, entry)
    state = check_entries(state)
    if previous is None:
        previous = {"tree_size": 0, "root_hash": "", "timestamp": 0}
    state = check_consistency(state, previous)
    state = judge_policy(state, policy, now)
    return state


# ---------------------------------------------------------------- STH stage

def test_zero_tree_size_is_malformed():
    doc = make_sth(count=0, root_hash="0" * 64,
                   signature=sign(LOG, 0, "0" * 64, NOW - 100))
    with pytest.raises(ValueError):
        parse_sth(doc)
    assert run_audit(doc, [], KEYS, now=NOW)["stage"] == "sth"


def test_sth_accepts_only_the_five_known_keys():
    base = make_sth()
    for broken in (
        dict(base, extra=1),
        {k: v for k, v in base.items() if k != "signature"},
        "not-a-dict",
    ):
        with pytest.raises(ValueError):
            parse_sth(broken)
        assert run_audit(broken, make_entries(), KEYS, now=NOW)["stage"] == "sth"


def test_sth_field_shapes():
    good = make_sth()
    with pytest.raises(ValueError):
        parse_sth(dict(good, log_id=""))
    with pytest.raises(ValueError):
        parse_sth(dict(good, log_id="bad\x00id"))
    with pytest.raises(ValueError):
        parse_sth(dict(good, log_id="bad\nid"))
    with pytest.raises(ValueError):
        parse_sth(dict(good, log_id="bad\x7fid"))
    with pytest.raises(ValueError):
        parse_sth(dict(good, tree_size=10**6 + 1))
    with pytest.raises(ValueError):
        parse_sth(dict(good, tree_size=True))
    with pytest.raises(ValueError):
        parse_sth(dict(good, timestamp=-1))
    with pytest.raises(ValueError):
        parse_sth(dict(good, root_hash=ROOT.upper()))
    with pytest.raises(ValueError):
        parse_sth(dict(good, signature=good["signature"][:-1] + "g"))


# ------------------------------------------------------------ signature stage

def test_signature_material_covers_all_fields_including_root():
    # Signature omitting root_hash must not validate.
    partial = hashlib.sha256(
        "|".join(("sth", LOG, str(COUNT), str(NOW - 100), KEY)).encode("ascii")
    ).hexdigest()
    doc = make_sth(signature=partial)
    with pytest.raises(ValueError):
        verify_sth(parse_sth(doc), KEYS)
    out = run_audit(doc, make_entries(), KEYS, now=NOW)
    assert out["stage"] == "signature" and out["log_id"] == "" and out["tree_size"] == 0


def test_signature_is_case_sensitive():
    # An uppercase signature string is itself malformed (lowercase hex only),
    # so parse_sth rejects it before signature comparison runs.
    doc = make_sth(signature=sign(LOG, COUNT, ROOT, NOW - 100).upper())
    with pytest.raises(ValueError):
        parse_sth(doc)
    assert run_audit(doc, make_entries(), KEYS, now=NOW)["stage"] == "sth"
    # A structurally valid signature that only differs in case cannot exist
    # once lowercasing is banned; prove the comparison itself is exact by
    # mutating one lowercase character to a different lowercase value.
    valid_sig = sign(LOG, COUNT, ROOT, NOW - 100)
    flipped = valid_sig[:-1] + ("0" if valid_sig[-1] != "0" else "1")
    near_miss = make_sth(signature=flipped)
    with pytest.raises(ValueError):
        verify_sth(parse_sth(near_miss), KEYS)
    assert run_audit(near_miss, make_entries(), KEYS, now=NOW)["stage"] == "signature"


def test_signature_binds_root_hash():
    stolen = make_sth(signature=sign(LOG, COUNT, "2" * 64, NOW - 100))
    with pytest.raises(ValueError):
        verify_sth(parse_sth(stolen), KEYS)


# -------------------------------------------------------------- entries stage

def test_entry_index_must_match_accepted_count():
    state = verify_sth(parse_sth(make_sth()), KEYS)
    state = accept_entry(state, make_entries(1)[0])
    for bad_index in (0, 2):
        with pytest.raises(ValueError):
            accept_entry(
                state,
                {"index": bad_index, "timestamp": ENTRY_TS + 1, "leaf_hash": leaf(1)},
            )


def test_uppercase_leaf_hash_is_malformed():
    state = verify_sth(parse_sth(make_sth()), KEYS)
    entry = dict(make_entries(1)[0], leaf_hash=leaf(0).upper())
    with pytest.raises(ValueError):
        accept_entry(state, entry)
    out = run_audit(make_sth(), [entry], KEYS, now=NOW)
    assert out["stage"] == "entries" and out["root_hash"] == ""


def test_entry_timestamp_bounds():
    state = verify_sth(parse_sth(make_sth()), KEYS)
    first = accept_entry(state, make_entries(1)[0])
    # later than the tree head timestamp
    with pytest.raises(ValueError):
        accept_entry(first, {"index": 1, "timestamp": NOW - 99, "leaf_hash": leaf(1)})
    # earlier than the previous entry timestamp
    with pytest.raises(ValueError):
        accept_entry(first, {"index": 1, "timestamp": ENTRY_TS - 1, "leaf_hash": leaf(1)})
    # equal timestamps are allowed (non-strict bounds)
    again = accept_entry(
        first, {"index": 1, "timestamp": ENTRY_TS, "leaf_hash": leaf(1)}
    )
    assert again["state"] == "entries"


def test_first_batch_timestamp_floor_is_previous_sth():
    previous = {"tree_size": 2, "root_hash": root(LEAVES[:2]), "timestamp": NOW - 500}
    too_old = make_entries(1, timestamp=NOW - 501)
    out = run_audit(make_sth(), too_old, KEYS, now=NOW, previous=previous)
    assert out["stage"] == "entries"
    # exactly at the previous STH timestamp is accepted
    on_floor = [
        {"index": i, "timestamp": NOW - 500 + i, "leaf_hash": leaf(i)}
        for i in range(COUNT)
    ]
    assert run_audit(make_sth(), on_floor, KEYS, now=NOW, previous=previous)["state"] == "verdict"


def test_entry_count_must_equal_tree_size():
    state = verify_sth(parse_sth(make_sth()), KEYS)
    for entry in make_entries(COUNT - 1):
        state = accept_entry(state, entry)
    with pytest.raises(ValueError):
        check_entries(state)
    out = run_audit(make_sth(), make_entries(COUNT - 1), KEYS, now=NOW)
    assert out["stage"] == "entries"


def test_root_recomputed_with_binary_split():
    damaged_entries = [
        dict(item, leaf_hash="0" * 64) if item["index"] == 3 else item
        for item in make_entries()
    ]
    with pytest.raises(ValueError):
        check_entries(
            accept_all(verify_sth(parse_sth(make_sth()), KEYS), damaged_entries)
        )
    assert run_audit(make_sth(), damaged_entries, KEYS, now=NOW)["stage"] == "entries"


def accept_all(state, entries):
    for entry in entries:
        state = accept_entry(state, entry)
    return state


# ----------------------------------------------------------- consistency stage

def test_size_rollback_is_rejected():
    previous = {"tree_size": COUNT + 1, "root_hash": "1" * 64, "timestamp": NOW - 5000}
    out = run_audit(make_sth(), make_entries(), KEYS, now=NOW, previous=previous)
    assert out["stage"] == "consistency"
    state = check_entries(accept_all(verify_sth(parse_sth(make_sth()), KEYS), make_entries()))
    with pytest.raises(ValueError):
        check_consistency(state, previous)


def test_prefix_root_must_match_previous_root():
    previous = {"tree_size": 3, "root_hash": "9" * 64, "timestamp": NOW - 5000}
    out = run_audit(make_sth(), make_entries(), KEYS, now=NOW, previous=previous)
    assert out["stage"] == "consistency"
    good = dict(previous, root_hash=root(LEAVES[:3]))
    assert run_audit(make_sth(), make_entries(), KEYS, now=NOW, previous=good)["state"] == "verdict"


def test_previous_timestamp_must_not_be_later():
    # A previous STH issued after the current one is denied at the
    # consistency stage. Such a timeline leaves no valid entry window, so the
    # direct stage call is used; run_audit additionally proves the pipeline
    # never returns a verdict for it.
    audited = check_entries(
        accept_all(verify_sth(parse_sth(make_sth()), KEYS), make_entries())
    )
    later_previous = {
        "tree_size": 2,
        "root_hash": root(LEAVES[:2]),
        "timestamp": NOW - 90,
    }
    with pytest.raises(ValueError):
        check_consistency(audited, later_previous)
    out = run_audit(
        make_sth(), make_entries(), KEYS, now=NOW, previous=later_previous
    )
    assert out["state"] == "rejected" and out["log_id"] == ""


def test_zero_sized_previous_requires_empty_root():
    state = check_entries(accept_all(verify_sth(parse_sth(make_sth()), KEYS), make_entries()))
    with pytest.raises(ValueError):
        check_consistency(state, {"tree_size": 0, "root_hash": "0" * 64, "timestamp": 0})


# ---------------------------------------------------------------- policy stage

def test_sth_timestamp_cannot_be_in_the_future():
    doc = make_sth(timestamp=NOW + 1,
                   signature=sign(LOG, COUNT, ROOT, NOW + 1))
    # default entry timestamps are far below NOW+1, so the pipeline reaches
    # the policy stage before being denied
    out = run_audit(doc, make_entries(), KEYS, "relaxed", now=NOW)
    assert out["stage"] == "policy" and out["state"] == "rejected"


def test_strict_policy_requires_four_leaves():
    small_leaves = [leaf(i) for i in range(3)]
    small_root = root(small_leaves)
    doc = make_sth(count=3, root_hash=small_root,
                   signature=sign(LOG, 3, small_root, NOW - 100))
    small_entries = make_entries(3)
    assert run_audit(doc, small_entries, KEYS, "strict", NOW)["stage"] == "policy"
    assert run_audit(doc, small_entries, KEYS, "relaxed", NOW)["state"] == "verdict"


def test_strict_mmd_boundary_is_one_full_day():
    # exactly one day old is still accepted; one second older is denied
    assert run_audit(
        make_sth(), make_entries(), KEYS, "strict", NOW - 100 + MMD
    )["state"] == "verdict"
    denied = run_audit(
        make_sth(), make_entries(), KEYS, "strict", NOW - 100 + MMD + 1
    )
    assert denied["stage"] == "policy" and denied["log_id"] == ""


# ------------------------------------------------------- rejection contract

def test_every_rejection_returns_empty_identity_and_zero_size():
    cases = [
        (make_sth(count=0, root_hash="0" * 64,
                  signature=sign(LOG, 0, "0" * 64, NOW - 100)), make_entries(), {}),
        (make_sth(signature="0" * 64), make_entries(), KEYS),
        (make_sth(), [dict(make_entries(1)[0], leaf_hash="A" * 64)], KEYS),
        (make_sth(), make_entries(COUNT - 1), KEYS),
    ]
    for doc, entries, keys in cases:
        out = run_audit(doc, entries, keys, now=NOW)
        assert out["state"] == "rejected"
        assert (out["log_id"], out["tree_size"], out["root_hash"]) == ("", 0, "")
        assert out["timestamp"] == 0 and out["entries"] == 0 and out["policy"] == ""


def test_failure_stops_at_the_first_broken_stage():
    # malformed STH must never reach the signature stage even with bad keys
    doc = make_sth(count=0, root_hash="0" * 64,
                   signature=sign(LOG, 0, "0" * 64, NOW - 100))
    out = run_audit(doc, [], {}, now=NOW)
    assert out["stage"] == "sth" and out["stages"] == ["sth"]


def test_non_list_entries_rejected_at_entries_stage():
    out = run_audit(make_sth(), object(), KEYS, now=NOW)
    assert out["stage"] == "entries"


# --------------------------------------------- path consistency / determinism

def test_one_shot_and_staged_paths_agree_on_acceptance():
    previous = {"tree_size": 3, "root_hash": root(LEAVES[:3]), "timestamp": NOW - 5000}
    one_shot = run_audit(make_sth(), make_entries(), KEYS, "strict", NOW, previous)
    stepwise = staged(make_sth(), make_entries(), previous)
    assert one_shot["state"] == "verdict" and stepwise["state"] == "judged"
    assert one_shot["root_hash"] == stepwise["root_hash"] == ROOT
    assert one_shot["tree_size"] == stepwise["tree_size"] == COUNT


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: dict(d, signature="0" * 64),
        lambda d: dict(d, root_hash="1" * 64,
                       signature=sign(LOG, COUNT, "1" * 64, NOW - 100)),
    ],
)
def test_one_shot_and_staged_paths_agree_on_rejection(mutate):
    doc = mutate(make_sth())
    one_shot = run_audit(doc, make_entries(), KEYS, now=NOW)
    with pytest.raises(ValueError):
        staged(doc, make_entries())
    assert one_shot["state"] == "rejected"


def test_large_batch_is_not_capped_on_either_path():
    # The old 4096-entry cap only existed in run_audit; both paths must accept
    # a well-formed tree beyond that size.
    size = 4100
    big_leaves = [leaf(10_000 + i) for i in range(size)]
    big_root = root(big_leaves)
    doc = make_sth(count=size, root_hash=big_root,
                   signature=sign(LOG, size, big_root, NOW - 100))
    batch = [
        {"index": i, "timestamp": ENTRY_TS, "leaf_hash": big_leaves[i]}
        for i in range(size)
    ]
    one_shot = run_audit(doc, batch, KEYS, "relaxed", NOW)
    assert one_shot["state"] == "verdict" and one_shot["entries"] == size
    stepwise = staged(doc, batch, policy="relaxed")
    assert stepwise["state"] == "judged" and stepwise["root_hash"] == big_root


def test_repeated_runs_are_deterministic():
    previous = {"tree_size": 2, "root_hash": root(LEAVES[:2]), "timestamp": NOW - 5000}
    first = run_audit(make_sth(), make_entries(), KEYS, "strict", NOW, previous)
    second = run_audit(make_sth(), make_entries(), KEYS, "strict", NOW, previous)
    assert first == second
