"""Regression tests for work order #5127: PROFINET DCP filter hardening.

Each group maps to one of the ten field defects reported on the mirror-port
capture or to the fixed processing order mandated by the remediation note.
The cases are derived from the stated 整改口径 (canonical frame grammar and
the fixed evaluate stage order), not from the implementation.
"""

from __future__ import annotations

import pytest

from dcpfilter import (
    DcpError,
    PolicyError,
    encode_reply,
    evaluate,
    format_events,
    new_state,
    parse_frame,
    parse_policy,
    run_requests,
)

POLICY = parse_policy(
    """
allow_service identify set identify_all reset
delay_max 100
xid_window 16
name_prefix plc-
"""
)

SET_ONLY = parse_policy(
    "allow_service set\ndelay_max 100\nxid_window 16\nname_prefix plc-"
)

NAME = "706c632d31"  # "plc-1"


def frame(frame_id="0xFEFE", service="identify", typ="request",
          xid="0x00000001", delay="0", blocks="02/05/" + NAME):
    text = f"{frame_id} {service} {typ} {xid} {delay}"
    if blocks is not None:
        text += f" {blocks}"
    return text


# ---------------------------------------------------------------- 1. frame id

@pytest.mark.parametrize("bad", [
    "0xfefe", "0xfeff", "0xFEfe", "0xFEfE", "0xFEFf",
    "0XFEFE", "0xFEFD", "FEFE",
])
def test_frame_id_must_be_exact_uppercase_value(bad):
    with pytest.raises(DcpError):
        parse_frame(f"{bad} identify request 0x00000001 0 02/05/" + NAME)


@pytest.mark.parametrize("fid", ["0xFEFE", "0xFEFF"])
def test_both_canonical_frame_ids_accepted(fid):
    parsed = parse_frame(frame(frame_id=fid, typ="response", xid="0x00000002"))
    assert parsed.frame_id == fid


# ---------------------------------------------------------------- 2. xid form

@pytest.mark.parametrize("bad_xid", [
    "0x0000001", "0x0001", "0x123", "0x000000001",
    "0x0000000a", "0x0000000G", "0X00000001", "00000001", "0x",
])
def test_xid_must_be_eight_uppercase_hex(bad_xid):
    with pytest.raises(DcpError):
        parse_frame(frame(xid=bad_xid))


@pytest.mark.parametrize("good_xid,value", [
    ("0x00000000", 0), ("0x0000000A", 0x0A), ("0xFFFFFFFF", 0xFFFFFFFF),
    ("0x1234ABCD", 0x1234ABCD),
])
def test_xid_canonical_values(good_xid, value):
    assert parse_frame(frame(xid=good_xid)).xid == value


# ---------------------------------------------------------------- 3. delay

@pytest.mark.parametrize("bad_delay", ["00", "01", "000", "00100", "65536",
                                       "99999", "-1", "+1", "1.0"])
def test_delay_canonical_decimal_and_hard_cap(bad_delay):
    with pytest.raises(DcpError):
        parse_frame(frame(delay=bad_delay))


@pytest.mark.parametrize("good_delay,value", [("0", 0), ("1", 1),
                                               ("100", 100), ("65535", 65535)])
def test_delay_boundaries(good_delay, value):
    assert parse_frame(frame(delay=good_delay)).delay == value


# ------------------------------------------------- 4. option/suboption pairs

@pytest.mark.parametrize("pair", ["01/02", "02/05", "03/0C", "FF/FF"])
def test_known_pairs_parse(pair):
    block = parse_frame(frame(service="reset", blocks=pair + "/")).blocks[0]
    assert (block.option, block.suboption) == (
        int(pair[:2], 16), int(pair[3:], 16)
    )


@pytest.mark.parametrize("bad_block", [
    "2/05/" + NAME, "02/5/" + NAME, "0a/05/" + NAME, "02/0c/",
    "02/0G/" + NAME, "01/05/" + NAME, "02/01/" + NAME,
    "00/00/00", "04/01/00", "FE/FF/", "0205/" + NAME, "02/05",
    "02/05/aa/bb",
])
def test_unknown_or_malformed_pair_rejected(bad_block):
    with pytest.raises(DcpError):
        parse_frame(frame(blocks=bad_block))


# ------------------------------------------------------------ 5. payload form

@pytest.mark.parametrize("bad_payload", [
    "706C632D31", "706c632D31", "706", "zz",
    "ab" * 33,
])
def test_payload_lowercase_whole_bytes_max_32(bad_payload):
    with pytest.raises(DcpError):
        parse_frame(frame(blocks="02/05/" + bad_payload))


def test_payload_boundary_and_empty():
    assert parse_frame(frame(blocks="02/05/")).blocks[0].data == b""
    assert parse_frame(frame(blocks="01/02/" + "ab" * 32)).blocks[0].data == (
        b"\xab" * 32
    )


# ------------------------------------------------- 6. block order/uniqueness

def test_sorted_unique_blocks_accepted():
    parsed = parse_frame(frame(
        service="set", blocks="01/02/0a000001 02/05/" + NAME
    ))
    assert [(b.option, b.suboption) for b in parsed.blocks] == [(1, 2), (2, 5)]
    parse_frame(frame(
        service="set",
        blocks="01/02/0a000001 02/05/" + NAME + " 03/0C/00",
    ))


@pytest.mark.parametrize("bad_blocks", [
    "02/05/" + NAME + " 01/02/0a000001",   # 02 before 01 (ticket symptom)
    "02/05/61 02/05/62",                    # exact duplicate pair
    "02/01/61 02/05/62 02/01/63",          # duplicate, non-adjacent
    "03/0C/01 01/02/02",                    # option descending
    "02/05/61 02/01/62",                    # suboption descending
])
def test_unsorted_or_duplicate_blocks_rejected(bad_blocks):
    with pytest.raises(DcpError):
        parse_frame(frame(service="set", blocks=bad_blocks))


def test_header_needs_five_tokens_and_text():
    with pytest.raises(DcpError):
        parse_frame("0xFEFE identify request 0x00000001")
    with pytest.raises(DcpError):
        parse_frame("not a frame")
    with pytest.raises(DcpError):
        parse_frame(123)


# ----------------------------------------------------------------- policy

def test_policy_strictness():
    with pytest.raises(PolicyError):
        parse_policy("allow_service set\nallow_service identify")
    with pytest.raises(PolicyError):
        parse_policy("allow_service bogust")
    with pytest.raises(PolicyError):
        parse_policy("allow_service set identify")  # wrong canonical order
    with pytest.raises(PolicyError):
        parse_policy("allow_service set set")
    with pytest.raises(PolicyError):
        parse_policy("allow_service")
    with pytest.raises(PolicyError):
        parse_policy("unknown_key 1")
    with pytest.raises(PolicyError):
        parse_policy("delay_max 0100")
    with pytest.raises(PolicyError):
        parse_policy("delay_max 65536")
    with pytest.raises(PolicyError):
        parse_policy("xid_window 0")
    with pytest.raises(PolicyError):
        parse_policy("xid_window 2147483648")
    with pytest.raises(PolicyError):
        parse_policy("name_prefix PLC-")
    with pytest.raises(PolicyError):
        parse_policy("name_prefix 1plc")
    with pytest.raises(PolicyError):
        parse_policy("name_prefix plc!")
    with pytest.raises(PolicyError):
        parse_policy("# only a comment\n")
    p = parse_policy("allow_service reset\n")
    assert (p.services, p.delay_max, p.xid_window, p.name_prefix) == (
        ("reset",), 65535, 16, ""
    )


# ------------------------------------------------------- stage 1: type gate

def test_response_is_rejected_and_never_consumes_xid():
    state = new_state()
    event = evaluate(
        state, parse_frame(frame(frame_id="0xFEFF", typ="response", xid="0x00000005")),
        POLICY,
    )
    assert event.action == "reject"
    assert state.last_xid is None
    assert (state.accepted, state.rejected, state.duplicate) == (0, 1, 0)

    # A response reusing the committed xid is still a type-gate reject:
    # the window/duplicate stage must not even run.
    evaluate(state, parse_frame(frame(xid="0x00000005")), POLICY)
    resp = evaluate(
        state, parse_frame(frame(frame_id="0xFEFF", typ="response", xid="0x00000005")),
        POLICY,
    )
    assert resp.action == "reject"
    assert state.duplicate == 0
    assert state.last_xid == 5


# ------------------------------------------- stage 2: modulo-2^32 window

def test_window_wrap_duplicate_and_far_reject():
    state = new_state()
    actions = [
        evaluate(state, parse_frame(frame(xid="0xFFFFFFFE")), POLICY).action,
        evaluate(state, parse_frame(frame(xid="0x00000001")), POLICY).action,
        evaluate(state, parse_frame(frame(xid="0x00000001")), POLICY).action,
        evaluate(state, parse_frame(frame(xid="0x00000012")), POLICY).action,
    ]
    assert actions == ["accept", "accept", "duplicate", "reject"]
    assert state.last_xid == 1
    assert (state.accepted, state.rejected, state.duplicate) == (2, 1, 1)


def test_window_boundary_is_inclusive_and_wrap_boundary():
    state = new_state()
    evaluate(state, parse_frame(frame(xid="0x00000064")), POLICY)  # last = 100
    assert evaluate(state, parse_frame(frame(xid="0x00000074")), POLICY).action == "accept"  # d=16
    assert evaluate(state, parse_frame(frame(xid="0x00000085")), POLICY).action == "reject"  # d=17

    state = new_state()
    evaluate(state, parse_frame(frame(xid="0xFFFFFFF0")), POLICY)
    assert evaluate(state, parse_frame(frame(xid="0x00000000")), POLICY).action == "accept"  # wrap d=16

    state = new_state()
    evaluate(state, parse_frame(frame(xid="0xFFFFFFF0")), POLICY)
    assert evaluate(state, parse_frame(frame(xid="0x00000001")), POLICY).action == "reject"  # wrap d=17


def test_outside_reject_keeps_reference_for_next_legal_frame():
    state = new_state()
    evaluate(state, parse_frame(frame(xid="0x00000010")), POLICY)  # last = 16
    far = evaluate(state, parse_frame(frame(xid="0x00000100")), POLICY)
    assert far.action == "reject" and "window" in far.reason
    assert state.last_xid == 16
    nxt = evaluate(state, parse_frame(frame(xid="0x00000011")), POLICY)
    assert nxt.action == "accept" and state.last_xid == 17


def test_duplicate_does_not_advance():
    state = new_state()
    assert evaluate(state, parse_frame(frame(xid="0x00000064")), POLICY).action == "accept"
    dup = evaluate(state, parse_frame(frame(xid="0x00000064")), POLICY)
    assert dup.action == "duplicate"
    assert state.last_xid == 100 and state.duplicate == 1
    assert evaluate(state, parse_frame(frame(xid="0x00000065")), POLICY).action == "accept"
    assert state.last_xid == 101


# ----------------------------- stages 3-5: service, delay, blocks, names

def test_service_allowlist_then_policy_delay():
    state = new_state()
    denied = evaluate(state, parse_frame(frame(service="identify", xid="0x00000001")), SET_ONLY)
    assert denied.action == "reject" and "not allowed" in denied.reason
    assert state.last_xid is None and state.rejected == 1

    state = new_state()
    assert evaluate(state, parse_frame(frame(
        service="set", xid="0x00000001")), SET_ONLY).action == "accept"

    state = new_state()
    assert evaluate(state, parse_frame(frame(
        delay="100", xid="0x00000001")), POLICY).action == "accept"
    state = new_state()
    slow = evaluate(state, parse_frame(frame(delay="101", xid="0x00000002")), POLICY)
    assert slow.action == "reject" and "delay" in slow.reason
    assert state.last_xid is None


def test_per_service_block_shapes():
    # identify: the helper's default block is the name block (accepted);
    # one FF/FF selector is accepted; zero/two/wrong-pair blocks reject.
    assert evaluate(new_state(), parse_frame(frame(service="identify")), POLICY).action == "accept"
    assert evaluate(new_state(), parse_frame(frame(service="identify", blocks="FF/FF/")), POLICY).action == "accept"
    assert evaluate(new_state(), parse_frame(frame(service="identify", blocks=None)), POLICY).action == "reject"
    assert evaluate(new_state(), parse_frame(frame(
        service="identify", blocks="02/05/" + NAME + " FF/FF/")), POLICY).action == "reject"
    assert evaluate(new_state(), parse_frame(frame(
        service="identify", blocks="01/02/0a000001")), POLICY).action == "reject"

    # identify_all: zero blocks only.
    assert evaluate(new_state(), parse_frame(frame(service="identify_all", blocks=None)), POLICY).action == "accept"
    assert evaluate(new_state(), parse_frame(frame(service="identify_all", blocks="FF/FF/")), POLICY).action == "reject"

    # set: one name block, or sorted ip+name; needs the name block; <= 2.
    assert evaluate(new_state(), parse_frame(frame(service="set")), POLICY).action == "accept"
    assert evaluate(new_state(), parse_frame(frame(
        service="set", blocks="01/02/0a000001 02/05/" + NAME)), POLICY).action == "accept"
    assert evaluate(new_state(), parse_frame(frame(
        service="set", blocks="01/02/0a000001")), POLICY).action == "reject"
    assert evaluate(new_state(), parse_frame(frame(
        service="set",
        blocks="01/02/0a000001 02/05/" + NAME + " 03/0C/00")), POLICY).action == "reject"

    # reset: exactly one FF/FF.
    assert evaluate(new_state(), parse_frame(frame(service="reset", blocks="FF/FF/")), POLICY).action == "accept"
    assert evaluate(new_state(), parse_frame(frame(service="reset", blocks=None)), POLICY).action == "reject"
    assert evaluate(new_state(), parse_frame(frame(service="reset", blocks="02/05/" + NAME)), POLICY).action == "reject"


def test_station_name_grammar_and_prefix():
    accepted = {
        "plc-1": "706c632d31",
        "plc-": "706c632d",
        "plc-a-b-c": "706c632d612d622d63",
        "plc-abc": "706c632d616263",
        "plc-z9": "706c632d7a39",
    }
    for name, hexname in accepted.items():
        state = new_state()
        event = evaluate(state, parse_frame(frame(
            service="set", xid="0x00000001", blocks="02/05/" + hexname)), SET_ONLY)
        assert event.action == "accept", (name, event.reason)
        assert state.last_xid == 1

    rejected = {
        "x1": "7831",            # grammar ok, wrong prefix (public ticket case)
        "plc0": "706c6330",      # grammar ok, missing dash prefix
        "Plc-1": "506c632d31",   # uppercase leading letter
        "PLC-1": "504c432d31",   # all uppercase
        "plc_1": "706c5f31",     # underscore
        "-a": "2d61",            # leading dash
        "1": "31",               # leading digit
        "long": "706c632d31" + "78" * 12,  # 17 chars > 16
        "nonascii": "ff",
        "empty": "",
    }
    for name, hexname in rejected.items():
        state = new_state()
        event = evaluate(state, parse_frame(frame(
            service="set", xid="0x00000001", blocks="02/05/" + hexname)), SET_ONLY)
        assert event.action == "reject", (name, event.action, event.reason)
        assert state.last_xid is None

    # No prefix configured -> grammar alone governs.
    no_prefix = parse_policy("allow_service identify\n")
    assert no_prefix.name_prefix == ""
    event = evaluate(new_state(), parse_frame(frame(blocks="02/05/616263")), no_prefix)
    assert event.action == "accept"


# ------------------------------------------------------------- stage order

def test_stage_order_fixed():
    # Type gate precedes the window gate: response with a duplicate xid is
    # a type reject and never increments the duplicate counter.
    state = new_state()
    evaluate(state, parse_frame(frame(xid="0x00000001")), POLICY)
    resp = evaluate(state, parse_frame(
        frame(frame_id="0xFEFF", typ="response", xid="0x00000001")), POLICY)
    assert resp.action == "reject" and state.duplicate == 0

    # Window precedes service/blocks: duplicate xid wins even though the
    # second frame uses a disallowed service and a bad name.
    set_only = SET_ONLY
    state = new_state()
    evaluate(state, parse_frame(frame(
        service="set", xid="0x00000001", blocks="02/05/" + NAME)), set_only)
    dup = evaluate(state, parse_frame(frame(
        service="identify", xid="0x00000001", blocks="02/05/616263")), set_only)
    assert dup.action == "duplicate"

    # Window precedes service allow-list and delay/name gates.
    narrow = parse_policy(
        "allow_service identify\ndelay_max 100\nxid_window 4\nname_prefix plc-"
    )
    state = new_state()
    evaluate(state, parse_frame(frame(xid="0x00000001")), narrow)
    ev = evaluate(state, parse_frame(frame(
        service="set", xid="0x00000064", delay="200", blocks="02/05/7831")), narrow)
    assert ev.action == "reject" and "window" in ev.reason

    # Service allow-list precedes the delay ceiling.
    no_reset = parse_policy(
        "allow_service identify set identify_all\n"
        "delay_max 100\nxid_window 16\nname_prefix plc-"
    )
    ev = evaluate(new_state(), parse_frame(
        frame(service="reset", delay="999", blocks="FF/FF/")), no_reset)
    assert ev.action == "reject" and "not allowed" in ev.reason

    # Delay precedes block/name validation.
    ev = evaluate(new_state(), parse_frame(frame(
        service="set", delay="101", blocks="02/05/7831")), POLICY)
    assert ev.action == "reject" and "delay" in ev.reason


def test_evaluate_input_guards():
    with pytest.raises(DcpError):
        evaluate(object(), parse_frame(frame()), POLICY)
    with pytest.raises(DcpError):
        evaluate(new_state(), parse_frame(frame()), object())


# ------------------------------------------- stream accounting/replay

def test_ticket_stream_rollback_sequence_summary():
    lines = [
        frame(xid="0x00000010"),
        frame(service="set", xid="0x00000020", blocks="02/05/7831"),
        frame(xid="0x00000011"),
    ]
    report = run_requests(lines, POLICY)
    assert [e.action for e in report.events] == ["accept", "reject", "accept"]
    assert encode_reply(report) == (
        "accepted=2 rejected=1 duplicate=0 last=0x00000011"
    )


def test_mixed_stream_counters_and_deterministic_replay():
    lines = [
        frame(xid="0x00000010"),
        frame(service="set", xid="0x00000020", blocks="02/05/7831"),
        frame(xid="0x00000011"),
        frame(xid="0x00000011"),  # duplicate of the committed 0x11
        frame(frame_id="0xFEFF", typ="response", xid="0x00000012"),
    ]
    first = run_requests(lines, POLICY)
    second = run_requests(lines, POLICY)
    assert first == second
    assert [e.action for e in first.events] == [
        "accept", "reject", "accept", "duplicate", "reject",
    ]
    assert (first.accepted, first.rejected, first.duplicate, first.last_xid) == (
        2, 2, 1, 0x00000011
    )
    assert encode_reply(first) == (
        "accepted=2 rejected=2 duplicate=1 last=0x00000011"
    )
    assert format_events(first).count("action=") == 5


def test_policy_text_equivalent_and_empty_stream():
    doc = (
        "allow_service identify set identify_all reset\n"
        "delay_max 100\nxid_window 16\nname_prefix plc-\n"
    )
    lines = [frame(xid="0x00000001")]
    assert run_requests(lines, doc) == run_requests(lines, POLICY)

    empty = run_requests([], POLICY)
    assert encode_reply(empty) == "accepted=0 rejected=0 duplicate=0 last=0x00000000"
    assert format_events(empty) == ""


def test_counters_match_events_and_replay_stable():
    from collections import Counter

    lines = [
        frame(xid="0x00000001"),
        frame(xid="0x00000001"),  # duplicate
        frame(service="set", xid="0x00000002", blocks="02/05/7831"),  # name reject
        frame(xid="0x00000003"),
    ]
    report = run_requests(lines, POLICY)
    counts = Counter(e.action for e in report.events)
    assert (report.accepted, report.rejected, report.duplicate) == (
        counts["accept"], counts["reject"], counts["duplicate"]
    )
    assert report.last_xid == 3
    assert run_requests(lines, POLICY) == report
