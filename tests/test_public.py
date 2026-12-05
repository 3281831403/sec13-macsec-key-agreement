"""Public smoke tests for MACsec key agreement."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from macsecka import (
    STAGES,
    agree,
    check_key_number,
    check_message_number,
    check_peers,
    derive_kek,
    header_of,
    open_sak,
    parse_mkpdu,
)

CAK = "11" * 16
CKN = "22" * 16
PEERS = ("01", "02")
PLAIN = "33" * 16
KEK = hashlib.sha256(b"kek" + bytes.fromhex(CAK)).digest()[:16].hex()


def seal(plain=PLAIN, kn=1, ckn=CKN, mn=1, peers=PEERS, cak=CAK):
    kek = hashlib.sha256(b"kek" + bytes.fromhex(cak)).digest()[:16]
    mask = hashlib.sha256(
        b"stream" + kek + bytes.fromhex(ckn) + kn.to_bytes(4, "big")
    ).digest()[:16]
    sealed = bytes(
        left ^ right for left, right in zip(bytes.fromhex(plain), mask)
    ).hex()
    header = "ckn=%s|mn=%d|kn=%d|peers=%s|sak=%s" % (ckn, mn, kn, ",".join(peers), sealed)
    icv = hmac.new(kek, header.encode("ascii"), hashlib.sha256).hexdigest()[:16]
    return header + "|icv=" + icv


def state():
    return {"ckn": CKN, "mn": 0, "kn": 0, "sak": "", "peers": PEERS}


def test_messages_and_member_lists_are_canonical() -> None:
    parsed = parse_mkpdu(seal())
    assert parsed["ckn"] == CKN
    assert parsed["peers"] == PEERS
    assert parsed["kn"] == 1
    assert parsed["mn"] == 1
    assert header_of(parsed) == seal().rsplit("|icv=", 1)[0]
    for broken in (
        seal().upper().replace("PEERS=01,02", "peers=01,02"),
        seal(mn=0).replace("mn=0", "mn=00"),
        seal(peers=("02", "01")),
        seal(peers=("01", "01")),
        seal(kn=0),
        seal().rsplit("|icv=", 1)[0] + "|icv=33",
        seal() + "|tag=01",
    ):
        with pytest.raises(ValueError):
            parse_mkpdu(broken)


def test_key_encryption_key_derivation_is_labelled() -> None:
    assert derive_kek(CAK) == KEK
    assert derive_kek("44" * 16) != KEK
    with pytest.raises(ValueError):
        derive_kek("11")
    with pytest.raises(ValueError):
        derive_kek("AB" * 16)
    opened = open_sak(parse_mkpdu(seal()), CAK)
    assert opened["state"] == "ok"
    assert opened["sak"] == PLAIN
    assert opened["kn"] == 1


def test_association_name_members_and_counters_are_bound() -> None:
    current = state()
    assert check_message_number(current, 1)["state"] == "ok"
    assert check_message_number(current, 0)["reason"] == "mn_replay"
    assert check_peers(current, PEERS)["state"] == "ok"
    assert check_peers(current, ("01",))["reason"] == "member_mismatch"
    assert check_peers(current, ("01", "02", "03"))["reason"] == "member_mismatch"
    assert check_peers(current, ("02", "01"))["reason"] == "malformed_members"
    wide = seal(ckn="22" * 8 + "33" * 8)
    run = agree(current, wide, CAK)
    assert run["stage"] == "ckn"
    assert run["reason"] == "ckn_mismatch"
    assert run["stages"] == ["parse", "ckn"]


def test_integrity_value_covers_every_field() -> None:
    message = seal()
    assert open_sak(parse_mkpdu(message), CAK)["sak"] == PLAIN
    tail = message[:-1] + ("0" if message[-1] != "0" else "1")
    assert open_sak(parse_mkpdu(tail), CAK)["reason"] == "bad_icv"
    head = message.split("|")
    head[4] = "sak=" + ("33" * 16)
    swapped = "|".join(head)
    assert open_sak(parse_mkpdu(swapped), CAK)["reason"] == "bad_icv"
    assert open_sak(parse_mkpdu(message), "44" * 16)["reason"] == "bad_icv"
    assert open_sak(parse_mkpdu(message), "11")["reason"] == "malformed_cak"


def test_agreement_walks_every_stage() -> None:
    current = state()
    opened = agree(current, seal(), CAK)
    assert opened["state"] == "accepted"
    assert opened["stage"] == "emit"
    assert opened["stages"] == list(STAGES)
    assert opened["sak"] == PLAIN
    assert opened["kn"] == 1
    assert opened["mn"] == 1
    assert agree(current, seal(), CAK) == opened
    stale = agree(current, seal(mn=0), CAK)
    assert stale["stage"] == "mn"
    assert stale["reason"] == "mn_replay"
    assert stale["stages"] == ["parse", "ckn", "mn"]
    assert stale["sak"] == ""
    advanced = dict(current, mn=3, kn=2)
    assert agree(advanced, seal(mn=3, kn=2), CAK)["reason"] == "mn_replay"
    same_key = agree(advanced, seal(mn=4, kn=2), CAK)
    assert same_key["stage"] == "sak"
    assert same_key["reason"] == "kn_replay"
    assert agree(advanced, seal(mn=4, kn=3), CAK)["state"] == "accepted"
    assert check_key_number(current, 0)["reason"] == "malformed_kn"
    assert check_key_number(advanced, 2)["reason"] == "kn_replay"