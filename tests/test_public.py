"""Public contract tests for the PROFINET DCP filter."""

from __future__ import annotations

import pytest

from dcpfilter import (
    DcpError,
    PolicyError,
    encode_reply,
    evaluate,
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

NAME = "706c632d31"


def test_frame_header_and_blocks_are_canonical() -> None:
    frame = parse_frame("0xFEFE identify request 0x00000001 0 02/05/" + NAME)
    assert (frame.frame_id, frame.service, frame.service_type) == (
        "0xFEFE",
        "identify",
        "request",
    )
    assert (frame.xid, frame.delay) == (1, 0)
    assert (frame.blocks[0].option, frame.blocks[0].suboption) == (0x02, 0x05)
    assert frame.blocks[0].data == b"plc-1"
    for bad in (
        "0xfefe identify request 0x00000001 0 02/05/" + NAME,
        "0xFEFE identify request 0x0000001 0 02/05/" + NAME,
        "0xFEFE identify request 0x00000001 0 01/05/" + NAME,
        "0xFEFE identify request 0x00000001 0 02/05/706C632D31",
        "0xFEFE set request 0x00000001 0 02/05/" + NAME + " 01/02/0a000001",
        "0xFEFE identify request 0x00000001 0 02/05/706",
    ):
        with pytest.raises(DcpError):
            parse_frame(bad)
    with pytest.raises(PolicyError):
        parse_policy("allow_service set\nallow_service identify")


def test_service_type_and_delay_are_gated() -> None:
    state = new_state()
    response = evaluate(
        state,
        parse_frame("0xFEFF identify response 0x00000002 0 02/05/" + NAME),
        POLICY,
    )
    assert response.action == "reject"
    state = new_state()
    slow = evaluate(
        state,
        parse_frame("0xFEFE identify request 0x00000003 101 02/05/" + NAME),
        POLICY,
    )
    assert slow.action == "reject"
    state = new_state()
    everything = evaluate(state, parse_frame("0xFEFE identify_all request 0x00000004 0"), POLICY)
    assert everything.action == "accept"
    fresh = evaluate(
        state,
        parse_frame("0xFEFE identify request 0x00000005 0 02/05/" + NAME),
        POLICY,
    )
    assert fresh.action == "accept"


def test_station_name_policy_and_reject_rollback() -> None:
    policy = parse_policy(
        "allow_service set\ndelay_max 100\nxid_window 16\nname_prefix plc-"
    )
    state = new_state()
    bad = evaluate(
        state, parse_frame("0xFEFE set request 0x00000001 0 02/05/7831"), policy
    )
    assert bad.action == "reject"
    assert state.last_xid is None
    good = evaluate(
        state, parse_frame("0xFEFE set request 0x00000002 0 02/05/" + NAME), policy
    )
    assert good.action == "accept"
    assert state.last_xid == 2


def test_transaction_window_handles_wrap_and_duplicates() -> None:
    state = new_state()
    first = evaluate(
        state,
        parse_frame("0xFEFE identify request 0xFFFFFFFE 0 02/05/" + NAME),
        POLICY,
    )
    wrap = evaluate(
        state,
        parse_frame("0xFEFE identify request 0x00000001 0 02/05/" + NAME),
        POLICY,
    )
    duplicate = evaluate(
        state,
        parse_frame("0xFEFE identify request 0x00000001 0 02/05/" + NAME),
        POLICY,
    )
    far = evaluate(
        state,
        parse_frame("0xFEFE identify request 0x00000012 0 02/05/" + NAME),
        POLICY,
    )
    assert (first.action, wrap.action, duplicate.action, far.action) == (
        "accept",
        "accept",
        "duplicate",
        "reject",
    )


def test_rejections_do_not_consume_transaction_ids() -> None:
    lines = [
        "0xFEFE identify request 0x00000010 0 02/05/" + NAME,
        "0xFEFE set request 0x00000020 0 02/05/7831",
        "0xFEFE identify request 0x00000011 0 02/05/" + NAME,
    ]
    report = run_requests(lines, POLICY)
    assert [event.action for event in report.events] == [
        "accept",
        "reject",
        "accept",
    ]
    assert (
        encode_reply(report)
        == "accepted=2 rejected=1 duplicate=0 last=0x00000011"
    )
