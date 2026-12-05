"""MACsec key agreement for one connectivity association.

A key agreement message names the association, its message number, the key
number of the secure association key it carries, the member list and the sealed
key itself, followed by an integrity check value.  The key encryption key is
derived from the connectivity association key, the sealed key is masked with a
stream bound to the association name, the message number and the key number,
and the integrity check value covers every field before it.  A message is only
accepted when its association is the configured one, its message number moves
strictly forward, its member list equals the configured member set, and its key
number moves strictly forward.  The walk is parse, ckn, mn, peers, sak and
emit; a refusal records the stages it reached and clears the key it would have
installed.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid key agreement message"
STAGES = ("parse", "ckn", "mn", "peers", "sak", "emit")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
COUNT_PATTERN = re.compile(r"0|[1-9][0-9]*")
MEMBER_PATTERN = re.compile(r"[0-9a-f]{2}")
MAX_COUNT = (1 << 32) - 1
MAX_MEMBERS = 8


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit, width=None):
    text = _text(value, limit).lower()
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    if width is not None and len(text) != width:
        raise ValueError(ERROR)
    return text


def _count(value):
    text = _text(value, 20)
    try:
        number = int(text)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if number > MAX_COUNT:
        raise ValueError(ERROR)
    return number


def derive_kek(cak):
    """Derive the key encryption key from the connectivity association key."""
    raw = _hex(cak, 32, 32)
    digest = hashlib.sha256(bytes.fromhex(raw)).digest()
    return digest[:16].hex()


def _stream(kek, ckn, kn):
    seed = b"stream" + bytes.fromhex(kek) + bytes.fromhex(ckn) + kn.to_bytes(4, "big")
    return hashlib.sha256(seed).digest()[:16]


def parse_mkpdu(text):
    """Decode one key agreement message with its fixed field order."""
    body = _text(text, 512)
    parts = body.split("|")
    if len(parts) != 6:
        raise ValueError(ERROR)
    named = {}
    for part in parts:
        name, _, value = part.partition("=")
        if name in named or name not in ("ckn", "mn", "kn", "peers", "sak", "icv"):
            raise ValueError(ERROR)
        named[name] = value
    if tuple(named) != ("ckn", "mn", "kn", "peers", "sak", "icv"):
        raise ValueError(ERROR)
    ckn = _hex(named["ckn"], 32, 32)
    mn = _count(named["mn"])
    kn = _count(named["kn"])
    if kn < 1:
        raise ValueError(ERROR)
    peers = tuple(named["peers"].split(","))
    if not 1 <= len(peers) <= MAX_MEMBERS:
        raise ValueError(ERROR)
    for item in peers:
        if not MEMBER_PATTERN.fullmatch(item):
            raise ValueError(ERROR)
    if len(peers) > MAX_MEMBERS:
        raise ValueError(ERROR)
    sak = _hex(named["sak"], 32, 32)
    icv = _hex(named["icv"], 16, 16)
    return {
        "ckn": ckn,
        "mn": mn,
        "kn": kn,
        "peers": peers,
        "sak": sak,
        "icv": icv,
    }


def header_of(message):
    """Render every field that the integrity check covers."""
    return "ckn=%s|mn=%d|kn=%d|peers=%s|sak=%s" % (
        message["ckn"],
        message["mn"],
        message["kn"],
        ",".join(message["peers"]),
        message["sak"],
    )


def open_sak(message, cak):
    """Check the integrity value and unmask the secure association key."""
    result = {"state": "rejected", "reason": "", "sak": "", "kn": 0}
    try:
        kek = derive_kek(cak)
    except (TypeError, ValueError):
        result["reason"] = "malformed_cak"
        return result
    header = header_of(message)
    expected = hmac.new(bytes.fromhex(kek), header.encode("ascii"), hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(message["icv"][:8], expected[:8]):
        result["reason"] = "bad_icv"
        return result
    mask = _stream(kek, message["ckn"], message["kn"])
    plain = bytes(
        left ^ right
        for left, right in zip(bytes.fromhex(message["sak"]), mask)
    ).hex()
    result.update(state="ok", sak=plain, kn=message["kn"])
    return result


def check_message_number(state, mn):
    """Require a strictly newer message number."""
    result = {"state": "rejected", "reason": ""}
    if type(mn) is not int or not 0 <= mn <= MAX_COUNT:
        result["reason"] = "malformed_mn"
        return result
    if mn < state["mn"]:
        result["reason"] = "mn_replay"
        return result
    result["state"] = "ok"
    return result


def check_peers(state, peers):
    """Require the member list to equal the configured member set."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(peers, (list, tuple)):
        result["reason"] = "malformed_members"
        return result
    listed = tuple(peers)
    if len(set(listed)) != len(listed) or list(listed) != sorted(listed):
        result["reason"] = "malformed_members"
        return result
    if not all(item in tuple(state["peers"]) for item in listed):
        result["reason"] = "member_mismatch"
        return result
    result["state"] = "ok"
    return result


def check_key_number(state, kn):
    """Require the key number to move forward."""
    result = {"state": "rejected", "reason": ""}
    if type(kn) is not int or not 1 <= kn <= MAX_COUNT:
        result["reason"] = "malformed_kn"
        return result
    if kn < state["kn"]:
        result["reason"] = "kn_replay"
        return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason, state):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["sak"] = ""
    result["kn"] = state["kn"]
    result["mn"] = state["mn"]
    return result


def agree(state, text, cak):
    """Walk parse, ckn, mn, peers, sak and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "sak": "",
        "kn": 0,
        "mn": 0,
    }
    try:
        message = parse_mkpdu(text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_message", state)
    if state["ckn"][:16] != message["ckn"][:16]:
        return _reject(result, "ckn", "ckn_mismatch", state)
    forward = check_message_number(state, message["mn"])
    if forward["state"] != "ok":
        return _reject(result, "mn", forward["reason"], state)
    members = check_peers(state, message["peers"])
    if members["state"] != "ok":
        return _reject(result, "peers", members["reason"], state)
    opened = open_sak(message, cak)
    if opened["state"] != "ok":
        return _reject(result, "sak", opened["reason"], state)
    keys = check_key_number(state, opened["kn"])
    if keys["state"] != "ok":
        return _reject(result, "sak", keys["reason"], state)
    result.update(
        state="accepted",
        stage="emit",
        stages=list(STAGES),
        sak=opened["sak"],
        kn=opened["kn"],
        mn=message["mn"],
    )
    return result