"""CT log audit: STH signature, entry batch, Merkle root, consistency, policy."""

from __future__ import annotations

import hashlib

ERROR = "invalid ct log audit"
STAGES = ("sth", "signature", "entries", "consistency", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
HEX = frozenset("0123456789abcdef")
MAX_LOG = 64
MAX_SIZE = 10**6
MAX_ENTRIES = 4096
MMD = 86400
STRICT_MIN_TREE = 4


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii() or not value.isprintable():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _node(left, right):
    return hashlib.sha256(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def _root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    # Iterative Merkle fold: slot k holds the pending left subtree of 2**k
    # leaves. A carry pairs the new right subtree against the pending left,
    # matching binary-split recursion exactly, with bounded stack depth so
    # trees up to MAX_SIZE leaves never hit the recursion limit.
    stack = []
    for leaf in leaves:
        digest = leaf
        level = 0
        while level < len(stack) and stack[level] is not None:
            digest = _node(stack[level], digest)
            stack[level] = None
            level += 1
        if level == len(stack):
            stack.append(digest)
        else:
            stack[level] = digest
    merged = None
    for digest in stack:
        if digest is not None:
            merged = digest if merged is None else _node(digest, merged)
    return merged


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the audit budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "mmd": MMD,
        "strict_min_tree": STRICT_MIN_TREE,
        "max_entries": MAX_ENTRIES,
    }


def parse_sth(document):
    """Validate a signed tree head and freeze its window."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"log_id", "tree_size", "root_hash", "timestamp", "signature"}:
        raise ValueError(ERROR)
    log_id = _text(document["log_id"], MAX_LOG)
    tree_size = _count(document["tree_size"], 1, MAX_SIZE)
    root_hash = _hex(document["root_hash"], 64)
    timestamp = _count(document["timestamp"], 0, 10**10)
    signature = _hex(document["signature"], 64)
    return {
        "state": "sth",
        "stage": "sth",
        "stages": list(STAGES[:1]),
        "log_id": log_id,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "timestamp": timestamp,
        "signature": signature,
        "leaves": [],
        "previous": {},
        "policy": "",
    }


def verify_sth(state, log_keys):
    """Check the tree head signature against the log key registry."""
    if state.get("state") != "sth":
        return state
    if not isinstance(log_keys, dict) or not log_keys:
        raise ValueError(ERROR)
    if state["log_id"] not in log_keys:
        raise ValueError(ERROR)
    registered_key = log_keys[state["log_id"]]
    if not isinstance(registered_key, str) or not registered_key.isascii():
        raise ValueError(ERROR)
    material = "|".join(
        (
            "sth",
            state["log_id"],
            str(state["tree_size"]),
            state["root_hash"],
            str(state["timestamp"]),
            registered_key,
        )
    )
    expected = hashlib.sha256(material.encode("ascii")).hexdigest()
    if state["signature"] != expected:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "signature"
    out["stage"] = "signature"
    out["stages"] = list(STAGES[:2])
    return out


def accept_entry(state, entry):
    """Append one log entry after checking its position and timestamp."""
    if state.get("state") not in ("signature", "entries"):
        return state
    if not isinstance(entry, dict) or set(entry) != {"index", "timestamp", "leaf_hash"}:
        raise ValueError(ERROR)
    index = _count(entry["index"], 0, MAX_SIZE)
    timestamp = _count(entry["timestamp"], 0, 10**10)
    leaf_hash = _hex(entry["leaf_hash"], 64)
    if index != len(state["leaves"]):
        raise ValueError(ERROR)
    if timestamp > state["timestamp"]:
        raise ValueError(ERROR)
    if state["leaves"]:
        floor = state["leaves"][-1]["timestamp"]
    elif state["previous"]:
        floor = state["previous"]["timestamp"]
    else:
        floor = 0
    if timestamp < floor:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "entries"
    out["stage"] = "entries"
    out["stages"] = list(STAGES[:3])
    out["leaves"] = state["leaves"] + [
        {"index": index, "timestamp": timestamp, "leaf_hash": leaf_hash}
    ]
    return out


def check_entries(state):
    """Recompute the tree root from the accepted entry batch."""
    if state.get("state") != "entries":
        return state
    if len(state["leaves"]) != state["tree_size"]:
        raise ValueError(ERROR)
    root = _root([item["leaf_hash"] for item in state["leaves"]])
    if root != state["root_hash"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "audited"
    out["stage"] = "entries"
    out["stages"] = list(STAGES[:3])
    return out


def check_consistency(state, previous):
    """Check that the current tree extends the previous one."""
    if state.get("state") != "audited":
        return state
    if not isinstance(previous, dict) or set(previous) != {
        "tree_size",
        "root_hash",
        "timestamp",
    }:
        raise ValueError(ERROR)
    size = _count(previous["tree_size"], 0, MAX_SIZE)
    timestamp = _count(previous["timestamp"], 0, 10**10)
    if size > state["tree_size"]:
        raise ValueError(ERROR)
    if timestamp > state["timestamp"]:
        raise ValueError(ERROR)
    if size == 0:
        if previous["root_hash"] != "":
            raise ValueError(ERROR)
        root_hash = ""
    else:
        root_hash = _hex(previous["root_hash"], 64)
        prefix_root = _root([item["leaf_hash"] for item in state["leaves"][:size]])
        if prefix_root != root_hash:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "consistent"
    out["stage"] = "consistency"
    out["stages"] = list(STAGES[:4])
    out["previous"] = {"tree_size": size, "root_hash": root_hash, "timestamp": timestamp}
    return out


def judge_policy(state, policy=DEFAULT_POLICY, now=0):
    """Judge the tree size and the maximum merge delay."""
    if state.get("state") != "consistent":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    now = _count(now, 0, 10**10)
    if state["timestamp"] > now:
        raise ValueError(ERROR)
    if policy == "strict":
        if state["tree_size"] < STRICT_MIN_TREE:
            raise ValueError(ERROR)
        if now - state["timestamp"] > MMD:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:5])
    out["policy"] = policy
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "log_id": "",
        "tree_size": 0,
        "root_hash": "",
        "timestamp": 0,
        "entries": 0,
        "policy": "",
    }


def run_audit(sth_document, entries, log_keys, policy=DEFAULT_POLICY, now=0, previous=None):
    """Walk sth, signature, entries, consistency, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_sth(sth_document)
    except ValueError:
        return _reject("sth", "malformed_sth")
    try:
        state = verify_sth(state, log_keys)
    except ValueError:
        return _reject("signature", "signature_bad")
    if previous is None:
        previous = {"tree_size": 0, "root_hash": "", "timestamp": 0}
    if isinstance(previous, dict):
        state = dict(state)
        state["previous"] = {
            "tree_size": previous.get("tree_size", 0),
            "root_hash": previous.get("root_hash", ""),
            "timestamp": previous.get("timestamp", 0),
        }
    if not isinstance(entries, list):
        return _reject("entries", "entry_rejected")
    for entry in entries:
        try:
            state = accept_entry(state, entry)
        except ValueError:
            return _reject("entries", "entry_rejected")
    try:
        state = check_entries(state)
    except ValueError:
        return _reject("entries", "root_mismatch")
    try:
        state = check_consistency(state, previous)
    except ValueError:
        return _reject("consistency", "consistency_broken")
    try:
        state = judge_policy(state, policy, now)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "verdict",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "log_id": state["log_id"],
        "tree_size": state["tree_size"],
        "root_hash": state["root_hash"],
        "timestamp": state["timestamp"],
        "entries": len(state["leaves"]),
        "policy": policy,
    }
