"""PROFINET DCP frame filtering and station name policy.

Requests pass four stages: header parsing, block validation, service policy,
and transaction window bookkeeping.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SERVICES = ("identify", "set", "identify_all", "reset")
TYPES = ("request", "response")
ALLOWED_PAIRS = frozenset(
    {(0x01, 0x02), (0x02, 0x05), (0x03, 0x0C), (0xFF, 0xFF)}
)
FRAME_ID = re.compile(r"0x(?:[Ff][Ee][Ff][Ee])\Z")
XID = re.compile(r"0x[0-9A-F]{1,8}\Z")
PAYLOAD = re.compile(r"[0-9a-fA-F]*\Z")
DECIMAL = re.compile(r"(0|[1-9][0-9]*)\Z")
PAIR = re.compile(r"[0-9A-F]{2}\Z")


class DcpError(ValueError):
    """Raised when a DCP frame cannot be decoded."""


class PolicyError(ValueError):
    """Raised when the DCP policy document is malformed."""


@dataclass(frozen=True)
class Block:
    option: int
    suboption: int
    data: bytes


@dataclass(frozen=True)
class Frame:
    frame_id: str
    service: str
    service_type: str
    xid: int
    delay: int
    blocks: tuple


@dataclass(frozen=True)
class Event:
    action: str
    service: str
    xid: int
    reason: str = ""


@dataclass
class State:
    last_xid: object = None
    accepted: int = 0
    rejected: int = 0
    duplicate: int = 0


@dataclass(frozen=True)
class Policy:
    services: tuple
    delay_max: int = 0xFFFF
    xid_window: int = 16
    name_prefix: str = ""


@dataclass(frozen=True)
class Report:
    events: tuple
    accepted: int
    rejected: int
    duplicate: int
    last_xid: object


def parse_frame(text):
    """Parse one DCP frame with its header and block list."""
    if not isinstance(text, str):
        raise DcpError("frame must be text")
    parts = text.split()
    if len(parts) < 5:
        raise DcpError("a frame carries a header and optional blocks")
    frame_id, service, service_type, xid_text, delay_text = parts[:5]
    if not FRAME_ID.match(frame_id):
        raise DcpError("frame id must be 0xFEFE or 0xFEFF in uppercase")
    if service not in SERVICES:
        raise DcpError("unknown service: %s" % service)
    if service_type not in TYPES:
        raise DcpError("service type must be request or response")
    if not XID.match(xid_text):
        raise DcpError("transaction id must be 0x and eight uppercase hex digits")
    if not DECIMAL.match(delay_text):
        raise DcpError("response delay must be a canonical decimal")
    delay = int(delay_text)
    if delay > 0xFFFF:
        raise DcpError("response delay is out of range")
    blocks = []
    for token in parts[5:]:
        pieces = token.split("/")
        if len(pieces) != 3:
            raise DcpError("a block is option/suboption/payload")
        option_text, sub_text, payload = pieces
        if not PAIR.match(option_text) or not PAIR.match(sub_text):
            raise DcpError("option and suboption are two uppercase hex digits")
        pair = (int(option_text, 16), int(sub_text, 16))
        if not PAYLOAD.match(payload):
            raise DcpError("block payload must be lowercase hex")
        if len(payload) % 2:
            raise DcpError("block payload must hold whole bytes")
        data = bytes.fromhex(payload)
        if len(data) > 32:
            raise DcpError("block payload is too long")
        blocks.append(Block(option=pair[0], suboption=pair[1], data=data))
    return Frame(
        frame_id=frame_id,
        service=service,
        service_type=service_type,
        xid=int(xid_text[2:], 16),
        delay=delay,
        blocks=tuple(blocks),
    )


def parse_policy(text):
    """Parse the DCP filter policy."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    services = None
    delay_max = None
    window = None
    prefix = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword, values = parts[0], parts[1:]
        if keyword == "allow_service":
            if services is not None:
                raise PolicyError("duplicate allow_service line")
            if not values:
                raise PolicyError("allow_service needs at least one service")
            for value in values:
                if value not in SERVICES:
                    raise PolicyError("unknown service in policy: %s" % value)
            if len(set(values)) != len(values):
                raise PolicyError("services must be unique")
            if tuple(values) != tuple(sorted(values, key=SERVICES.index)):
                raise PolicyError("services must follow the canonical order")
            services = tuple(values)
            continue
        if keyword not in ("delay_max", "xid_window", "name_prefix"):
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if len(values) != 1:
            raise PolicyError("%s takes one value" % keyword)
        if keyword == "name_prefix":
            if prefix is not None:
                raise PolicyError("duplicate name_prefix line")
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,15}", values[0]):
                raise PolicyError("name prefix must be lowercase letters, digits or dashes")
            prefix = values[0]
            continue
        if not DECIMAL.match(values[0]):
            raise PolicyError("%s must be a canonical decimal" % keyword)
        number = int(values[0])
        if keyword == "delay_max":
            if delay_max is not None:
                raise PolicyError("duplicate delay_max line")
            if not 0 <= number <= 0xFFFF:
                raise PolicyError("delay_max is out of range")
            delay_max = number
        else:
            if window is not None:
                raise PolicyError("duplicate xid_window line")
            if not 1 <= number <= 0x7FFFFFFF:
                raise PolicyError("xid_window is out of range")
            window = number
    if services is None:
        raise PolicyError("policy needs an allow_service line")
    return Policy(
        services=services,
        delay_max=0xFFFF if delay_max is None else delay_max,
        xid_window=16 if window is None else window,
        name_prefix="" if prefix is None else prefix,
    )


def new_state():
    """Return a fresh transaction state."""
    return State()


def _classify_xid(state, frame, policy):
    if state.last_xid is None:
        return "fresh"
    delta = frame.xid - state.last_xid
    if delta == 0:
        return "duplicate"
    if delta < 0:
        return "outside"
    if delta > policy.xid_window:
        return "outside"
    return "fresh"


def _name_ok(data, policy):
    try:
        name = data.decode("ascii")
    except UnicodeDecodeError:
        return False
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,15}", name):
        return False
    return True


def _check_blocks(frame, policy):
    blocks = frame.blocks
    if frame.service == "identify":
        if len(blocks) != 1:
            return "identify takes exactly one block"
        if (blocks[0].option, blocks[0].suboption) not in ((0x02, 0x05), (0xFF, 0xFF)):
            return "identify takes a name or all selector block"
    elif frame.service == "identify_all":
        if blocks:
            return "identify_all takes no block"
    elif frame.service == "set":
        if not 1 <= len(blocks) <= 2:
            return "set takes one or two blocks"
        if not any((block.option, block.suboption) == (0x02, 0x05) for block in blocks):
            return "set needs a name block"
    else:
        if len(blocks) != 1 or (blocks[0].option, blocks[0].suboption) != (0xFF, 0xFF):
            return "reset takes one all selector block"
    for block in blocks:
        if (block.option, block.suboption) == (0x02, 0x05):
            if not _name_ok(block.data, policy):
                return "name of station is outside the policy"
    return None


def _reject(state, frame, reason):
    state.rejected += 1
    state.last_xid = frame.xid
    return Event(action="reject", service=frame.service, xid=frame.xid, reason=reason)


def evaluate(state, frame, policy):
    """Evaluate one parsed frame against policy and transaction state."""
    if not isinstance(state, State):
        raise DcpError("evaluate needs a transaction state")
    if not isinstance(policy, Policy):
        raise DcpError("evaluate needs a policy")
    verdict = _classify_xid(state, frame, policy)
    if verdict == "duplicate":
        state.duplicate += 1
        return Event(
            action="duplicate", service=frame.service, xid=frame.xid,
            reason="transaction identifier was already used",
        )
    if verdict == "outside":
        return _reject(state, frame, "transaction id is outside the acceptance window")
    if frame.service not in policy.services:
        return _reject(state, frame, "service is not allowed")
    if frame.delay > 0xFFFF:
        return _reject(state, frame, "response delay exceeds the policy")
    problem = _check_blocks(frame, policy)
    if problem is not None:
        return _reject(state, frame, problem)
    state.last_xid = frame.xid
    state.accepted += 1
    return Event(action="accept", service=frame.service, xid=frame.xid)


def run_requests(lines, policy):
    """Parse and evaluate a whole request stream."""
    policy_doc = policy if isinstance(policy, Policy) else parse_policy(policy)
    state = new_state()
    events = []
    for line in lines:
        events.append(evaluate(state, parse_frame(line), policy_doc))
    return Report(
        events=tuple(events),
        accepted=state.accepted,
        rejected=state.rejected,
        duplicate=state.duplicate,
        last_xid=state.last_xid,
    )


def encode_reply(report):
    """Render the transaction summary as one stable line."""
    last = 0 if report.last_xid is None else report.last_xid
    return "accepted=%d rejected=%d duplicate=%d last=0x%08x" % (
        report.accepted, report.rejected, report.duplicate, last
    )


def format_events(report):
    """Render each transaction event as one line."""
    return "\n".join(
        "service=%s xid=0x%08x action=%s reason=%s"
        % (event.service, event.xid, event.action, event.reason)
        for event in report.events
    )


__all__ = [
    "Block",
    "DcpError",
    "Event",
    "Frame",
    "Policy",
    "PolicyError",
    "Report",
    "State",
    "encode_reply",
    "evaluate",
    "format_events",
    "new_state",
    "parse_frame",
    "parse_policy",
    "run_requests",
]