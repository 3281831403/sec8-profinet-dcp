"""PROFINET DCP frame filtering and station name policy.

A frame is five canonical header fields -- frame id, service, type,
transaction id and response delay -- followed by zero or more canonical
blocks of the form ``option/suboption/payload``.

``evaluate`` implements the fixed processing order mandated by work
order #5127:

1. **Type gate** -- only ``request`` frames enter the evaluation pipeline;
   every other type is a ``reject`` event and never touches transaction
   state.
2. **Transaction window** -- the distance from the last *committed*
   transaction id is measured on the modulo ``2**32`` ring.  Distance
   zero is a duplicate replay; a distance greater than ``xid_window`` is
   outside the acceptance window and rejected.
3. **Service allow-list** and the policy response-delay ceiling.
4. **Per-service block count/shape** and the station-name grammar plus
   the configured policy prefix.
5. **Commit** the transaction id -- this happens only after every gate
   above has passed.

Rejected and duplicate frames never advance ``State.last_xid``, so
replaying the same stream always yields the same report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SERVICES = ("identify", "set", "identify_all", "reset")
TYPES = ("request", "response")

#: Frame identifiers accepted in canonical uppercase form.
FRAME_IDS = frozenset(("0xFEFE", "0xFEFF"))

#: Known option/suboption pairings (each component is two uppercase hex).
ALLOWED_PAIRS = frozenset(
    {(0x01, 0x02), (0x02, 0x05), (0x03, 0x0C), (0xFF, 0xFF)}
)

#: Transaction ids are 32-bit; window distances wrap modulo 2**32.
XID_MODULUS = 1 << 32

#: Header-level hard ceiling for the response delay.
MAX_DELAY = 0xFFFF

#: Maximum payload size of one block, in bytes.
MAX_PAYLOAD_BYTES = 32

#: Station name grammar: lowercase letter first, then lowercase letters,
#: digits or dashes, total length at most 16.
NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,15}\Z")

#: ``0x`` followed by exactly eight *uppercase* hex digits.
XID_RE = re.compile(r"0x[0-9A-F]{8}\Z")

#: Exactly two uppercase hex digits.
PAIR_RE = re.compile(r"[0-9A-F]{2}\Z")

#: Lowercase hexadecimal payload (empty payload is allowed syntactically).
PAYLOAD_RE = re.compile(r"[0-9a-f]*\Z")

#: Canonical decimal: ``0`` or a non-zero digit followed by digits, no
#: leading zeros and no sign.
DECIMAL_RE = re.compile(r"(?:0|[1-9][0-9]*)\Z")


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
    delay_max: int = MAX_DELAY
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
    """Parse one DCP frame with its header and block list.

    Every canonical-form violation raises :class:`DcpError`: a frame id
    that is not exactly ``0xFEFE``/``0xFEFF`` in uppercase, an unknown
    service or type, a transaction id that is not ``0x`` plus eight
    uppercase hex digits, a non-canonical or out-of-range delay, a
    malformed or unknown option/suboption pair, non-lowercase or
    over-long payload hex, or blocks that are not sorted by
    ``(option, suboption)`` ascending and unique.
    """
    if not isinstance(text, str):
        raise DcpError("frame must be text")
    parts = text.split()
    if len(parts) < 5:
        raise DcpError("a frame carries a header and optional blocks")
    frame_id, service, service_type, xid_text, delay_text = parts[:5]

    if frame_id not in FRAME_IDS:
        raise DcpError("frame id must be exactly 0xFEFE or 0xFEFF in uppercase")
    if service not in SERVICES:
        raise DcpError("unknown service: %s" % service)
    if service_type not in TYPES:
        raise DcpError("service type must be request or response")
    if XID_RE.match(xid_text) is None:
        raise DcpError(
            "transaction id must be 0x followed by eight uppercase hex digits"
        )
    if DECIMAL_RE.match(delay_text) is None:
        raise DcpError("response delay must be a canonical decimal without leading zeros")
    delay = int(delay_text)
    if delay > MAX_DELAY:
        raise DcpError("response delay must not exceed 65535")

    blocks = []
    pairs = []
    for token in parts[5:]:
        pieces = token.split("/")
        if len(pieces) != 3:
            raise DcpError("a block must be written option/suboption/payload")
        option_text, suboption_text, payload_text = pieces

        if PAIR_RE.match(option_text) is None or PAIR_RE.match(suboption_text) is None:
            raise DcpError(
                "option and suboption must each be two uppercase hex digits"
            )
        pair = (int(option_text, 16), int(suboption_text, 16))
        if pair not in ALLOWED_PAIRS:
            raise DcpError("option/suboption pair is not a known DCP pairing")

        if PAYLOAD_RE.match(payload_text) is None:
            raise DcpError("block payload must be lowercase hexadecimal")
        if len(payload_text) % 2:
            raise DcpError("block payload must hold whole bytes")
        data = bytes.fromhex(payload_text)
        if len(data) > MAX_PAYLOAD_BYTES:
            raise DcpError("block payload must be at most 32 bytes")

        blocks.append(Block(option=pair[0], suboption=pair[1], data=data))
        pairs.append(pair)

    # Blocks must be ordered by (option, suboption) ascending and must not
    # repeat a pair.  These are framing/canonicality rules, so violations
    # are decode errors rather than policy rejections.
    if pairs != sorted(pairs):
        raise DcpError(
            "blocks must be ordered by option then suboption in ascending order"
        )
    if len(set(pairs)) != len(pairs):
        raise DcpError("blocks must not repeat an option/suboption pair")

    return Frame(
        frame_id=frame_id,
        service=service,
        service_type=service_type,
        xid=int(xid_text[2:], 16),
        delay=delay,
        blocks=tuple(blocks),
    )


def parse_policy(text):
    """Parse the DCP filter policy document.

    The document is line oriented with keywords ``allow_service``,
    ``delay_max``, ``xid_window`` and ``name_prefix``.  Malformed
    documents raise :class:`PolicyError`.
    """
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
            if NAME_RE.match(values[0]) is None:
                raise PolicyError(
                    "name prefix must start with a lowercase letter and contain "
                    "only lowercase letters, digits or dashes"
                )
            prefix = values[0]
            continue
        if DECIMAL_RE.match(values[0]) is None:
            raise PolicyError("%s must be a canonical decimal" % keyword)
        number = int(values[0])
        if keyword == "delay_max":
            if delay_max is not None:
                raise PolicyError("duplicate delay_max line")
            if not 0 <= number <= MAX_DELAY:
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
        delay_max=MAX_DELAY if delay_max is None else delay_max,
        xid_window=16 if window is None else window,
        name_prefix="" if prefix is None else prefix,
    )


def new_state():
    """Return a fresh transaction state."""
    return State()


def _classify_xid(state, frame, policy):
    """Classify the frame's transaction id against the last committed one.

    Distance is measured on the mod-``2**32`` ring so that ids wrapping
    from ``0xFFFFFFFF`` to ``0x00000000`` remain inside the window.  A
    zero distance is a replay of the committed transaction; a distance
    greater than the configured window is outside acceptance.
    """
    if state.last_xid is None:
        return "fresh"
    delta = (frame.xid - state.last_xid) % XID_MODULUS
    if delta == 0:
        return "duplicate"
    if delta > policy.xid_window:
        return "outside"
    return "fresh"


def _name_ok(data, policy):
    """Validate a station name against the name grammar and policy prefix."""
    try:
        name = data.decode("ascii")
    except UnicodeDecodeError:
        return False
    if NAME_RE.match(name) is None:
        return False
    return name.startswith(policy.name_prefix)


def _check_blocks(frame, policy):
    """Check per-service block count and shape.

    Returns ``None`` when the blocks are acceptable, otherwise a
    human-readable rejection reason.  Canonical pair membership and
    ordering have already been enforced by :func:`parse_frame`; this
    stage applies the service-specific shape rules and the station-name
    policy.
    """
    blocks = frame.blocks
    if frame.service == "identify":
        if len(blocks) != 1:
            return "identify takes exactly one block"
        if (blocks[0].option, blocks[0].suboption) not in (
            (0x02, 0x05),
            (0xFF, 0xFF),
        ):
            return "identify takes a station name or an all-selector block"
    elif frame.service == "identify_all":
        if blocks:
            return "identify_all takes no block"
    elif frame.service == "set":
        if not 1 <= len(blocks) <= 2:
            return "set takes one or two blocks"
        if not any(
            (block.option, block.suboption) == (0x02, 0x05) for block in blocks
        ):
            return "set needs a station name block"
    else:  # reset
        if len(blocks) != 1 or (blocks[0].option, blocks[0].suboption) != (
            0xFF,
            0xFF,
        ):
            return "reset takes exactly one all-selector block"

    for block in blocks:
        if (block.option, block.suboption) == (0x02, 0x05):
            if not _name_ok(block.data, policy):
                return "station name does not match the required grammar or policy prefix"
    return None


def _reject(state, frame, reason):
    """Record a rejection without advancing the committed transaction id."""
    state.rejected += 1
    return Event(action="reject", service=frame.service, xid=frame.xid, reason=reason)


def evaluate(state, frame, policy):
    """Evaluate one parsed frame against policy and transaction state.

    The stage order is fixed: type gate -> modulo-2**32 transaction
    window -> service allow-list -> delay ceiling -> per-service block
    shape and station-name policy -> commit the transaction id.  Any
    rejection or duplicate leaves ``state.last_xid`` untouched.
    """
    if not isinstance(state, State):
        raise DcpError("evaluate needs a transaction state")
    if not isinstance(policy, Policy):
        raise DcpError("evaluate needs a policy")

    # Stage 1: only request frames are evaluated as requests.  A response
    # is a rejection for the filter, not something to execute, and it
    # must not participate in transaction bookkeeping.
    if frame.service_type != "request":
        return _reject(state, frame, "only request frames are evaluated as requests")

    # Stage 2: transaction-id window on the modulo-2**32 ring.
    verdict = _classify_xid(state, frame, policy)
    if verdict == "duplicate":
        state.duplicate += 1
        return Event(
            action="duplicate",
            service=frame.service,
            xid=frame.xid,
            reason="transaction identifier was already committed",
        )
    if verdict == "outside":
        return _reject(state, frame, "transaction id is outside the acceptance window")

    # Stage 3: service allow-list.
    if frame.service not in policy.services:
        return _reject(state, frame, "service is not allowed by policy")

    # Stage 4: policy response-delay ceiling (the parser already enforced
    # the hard 65535 frame-level maximum).
    if frame.delay > policy.delay_max:
        return _reject(
            state,
            frame,
            "response delay %d exceeds the policy limit %d"
            % (frame.delay, policy.delay_max),
        )

    # Stage 5: per-service block count/shape and station-name policy.
    problem = _check_blocks(frame, policy)
    if problem is not None:
        return _reject(state, frame, problem)

    # Stage 6: every gate passed -- commit the transaction id.
    state.last_xid = frame.xid
    state.accepted += 1
    return Event(action="accept", service=frame.service, xid=frame.xid)


def run_requests(lines, policy):
    """Parse and evaluate a whole request stream against fresh state.

    A ``Policy`` object or a policy document string is accepted.  State
    starts empty on every call, so replaying the same ``lines`` produces
    an equal :class:`Report`.
    """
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
        report.accepted,
        report.rejected,
        report.duplicate,
        last,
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
