from enum import IntEnum
from pydantic import BaseModel, Field


MIN_VERIFIED_PKTS = 3


class AlertSeverity(IntEnum):
    P1_CRITICAL = 1
    P2_HIGH = 2
    P3_INFO = 3
    P4_AUDIT = 4


def _as_int(value, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


# The severity resolution policy is part of the verified feature-map semantics.
SEVERITY_RESOLUTION_VERSION = "catalogue-if-valid-report-v1"


def resolve_effective_severity(reported: object, catalogued: int | None = None) -> int:
    """Resolve a P-level; malformed/missing reports fail closed before KB lookup.

    Valid reports use the trusted catalogue for known signatures; unknown
    signatures retain their reported P-level. A P-level alone never authorizes DROP.
    """
    level = _as_int(reported, 0)
    if level not in (1, 2, 3, 4):
        return 4
    if catalogued is None:
        return level
    return catalogued if catalogued in (1, 2, 3, 4) else 4


class SuricataAlert(BaseModel):
    timestamp: str = ""
    src_ip: str
    dest_ip: str = ""
    src_port: int = 0
    dest_port: int = 0
    proto: str = "tcp"
    alert: dict = Field(default_factory=dict)
    # Raw alert payload preserved for audit
    raw: dict = Field(default_factory=dict)

    # Both properties are total: a malformed value maps to the non-enforcing default
    # (unknown signature, P4) instead of raising, so it can never yield an enforceable intent.
    @property
    def sid(self) -> int:
        return _as_int(self.alert.get("signature_id", 0), 0)

    @property
    def severity(self) -> int:
        return resolve_effective_severity(self.alert.get("severity"))

    @property
    def effective_severity(self) -> int:
        """P-level for the runtime decision path; retain the raw report for audit."""
        from ..core.knowledge import get_sid_info
        info = get_sid_info(self.sid)
        return resolve_effective_severity(self.alert.get("severity"), info["severity"] if info else None)

    @property
    def signature(self) -> str:
        return str(self.alert.get("signature", ""))

    @property
    def category(self) -> str:
        return str(self.alert.get("category", ""))

    @property
    def source_verified(self) -> bool:
        """True when the IDS saw a bidirectional TCP exchange beyond the handshake for this flow
        (>= 3 packets each way). Replies go to the real owner of src_ip, so an off-path sender
        with a forged source address cannot produce this; a single unanswered packet (a SYN to a
        denied or closed port, or an alert injected without flow counters) is not verified."""
        flow = self.raw.get("flow") if isinstance(self.raw, dict) else None
        if not isinstance(flow, dict) or str(self.proto).upper() != "TCP":
            return False
        return (_as_int(flow.get("pkts_toserver"), 0) >= MIN_VERIFIED_PKTS
                and _as_int(flow.get("pkts_toclient"), 0) >= MIN_VERIFIED_PKTS)

    @classmethod
    def from_raw(cls, data: dict) -> "SuricataAlert":
        return cls(
            timestamp=data.get("timestamp", ""),
            src_ip=data.get("src_ip", ""),
            dest_ip=data.get("dest_ip", ""),
            src_port=data.get("src_port", 0),
            dest_port=data.get("dest_port", 0),
            proto=data.get("proto", "tcp"),
            alert=data.get("alert", {}),
            raw=data,
        )
