"""Experimental offline policy evaluator, not a browser or security product."""
from dataclasses import dataclass
from datetime import datetime, timezone
import re
from urllib.parse import urlsplit
from uuid import uuid4

POLICY_VERSION = "0.1.0"
FIELDS = frozenset(("destination", "hops", "declared", "observed", "method",
                    "permissions", "observation_complete"))
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
AUTHORITY = re.compile(rf"(?P<host>{LABEL}(?:\.{LABEL})+)(?::443)?", re.ASCII)

@dataclass(frozen=True)
class Decision:
    decision: str
    reason: str

def _origin(url):
    # Intentionally restricted subset: ASCII HTTPS DNS names only.
    # A real browser adapter must supply its own canonical origin.
    if not isinstance(url, str) or not (1 <= len(url) <= 8192):
        return None
    if not url.isascii() or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url) or "\\" in url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme != "https":
        return None
    match = AUTHORITY.fullmatch(parts.netloc.lower())
    if not match:
        return None
    host = match.group("host")
    # Reject textual IP forms and numeric final labels.
    if len(host) > 253 or host.split(".")[-1].isdigit():
        return None
    return "https://" + host

def _block(reason):
    return Decision("BLOCK", reason)

def evaluate(expected_origin, observation):
    """Evaluate only caller-supplied observations, never open or fetch a URL.

    This is a narrow read-only example. MATCHES_POLICY does not mean safe.
    A real integration must derive observations from a trusted enforcement
    adapter (not from the web page itself), then enforce decision before action.
    """
    allowed = _origin(expected_origin)
    if allowed is None or expected_origin != allowed:
        return _block("invalid_policy")
    if not isinstance(observation, dict) or set(observation) != FIELDS:
        return _block("invalid_observation")
    if observation["observation_complete"] is not True:
        return _block("incomplete_observation")
    destination = _origin(observation["destination"])
    if destination is None:
        return _block("invalid_destination")
    if destination != allowed:
        return _block("destination_mismatch")
    hops = observation["hops"]
    if not isinstance(hops, list) or len(hops) > 32:
        return _block("invalid_observation")
    for url in hops:
        hop = _origin(url)
        if hop is None:
            return _block("invalid_hop")
        if hop != allowed:
            return _block("hop_mismatch")
    if observation["declared"] != "read" or observation["observed"] != "read":
        return _block("out_of_scope_action")
    if observation["method"] != "GET":
        return _block("out_of_scope_method")
    permissions = observation["permissions"]
    if not isinstance(permissions, list) or permissions:
        return _block("unexpected_permission")
    return Decision("MATCHES_POLICY", "scope_match")

def receipt(result):
    """Return an intentionally minimal event; caller controls local storage."""
    allowed_reasons = {
        "invalid_policy", "invalid_observation", "incomplete_observation",
        "invalid_destination", "destination_mismatch", "invalid_hop", "hop_mismatch",
        "out_of_scope_action", "out_of_scope_method", "unexpected_permission", "scope_match"
    }
    if not isinstance(result, Decision) or not isinstance(result.reason, str) or result.reason not in allowed_reasons:
        result = _block("invalid_observation")
    if (result.decision, result.reason) != ("MATCHES_POLICY", "scope_match"):
        result = _block(result.reason if result.reason != "scope_match" else "invalid_observation")
    return {"event_id": str(uuid4()), "utc": datetime.now(timezone.utc).isoformat(),
            "policy_version": POLICY_VERSION, "decision": result.decision, "reason": result.reason}
