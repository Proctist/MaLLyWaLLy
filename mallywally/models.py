"""Shared records for drives, signatures, and scan results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

KINDS = {
    "test",
    "worm",
    "trojan",
    "virus",
    "ransomware",
    "dropper",
    "infostealer",
    "backdoor",
    "pup",
    "suspicious",
}

SEVERITIES = set(SEVERITY_ORDER)


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 9)


def format_size(num: int) -> str:
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{num} B"


@dataclass
class USBVolume:
    device: str
    disk: str
    label: str
    size: str
    fstype: str
    mountpoint: str | None
    uuid: str


@dataclass
class HashRecord:
    sha256: str
    md5: str
    name: str
    family: str
    kind: str
    severity: str
    description: str


@dataclass
class Indicator:
    id: str
    where: str
    kind: str
    family: str
    severity: str
    description: str
    regex: object | None = None
    names: set[str] = field(default_factory=set)
    extensions: set[str] = field(default_factory=set)


@dataclass
class SignatureSet:
    hashes: list[HashRecord]
    by_sha256: dict[str, HashRecord]
    by_md5: dict[str, HashRecord]
    indicators: list[Indicator]
    warnings: list[str]


@dataclass
class FileView:
    rel: str
    name: str
    ext: str
    at_root: bool
    header: bytes
    data: bytes
    text: str
    sha256: str
    md5: str
    size: int


@dataclass
class Hit:
    path: str
    kind: str
    family: str
    severity: str
    method: str
    rule: str
    detail: str
    sha256: str
    md5: str
    size: int


@dataclass
class ScanOptions:
    max_pattern_bytes: int = 2_000_000
    max_file_bytes: int | None = None
    use_clamav: bool = False
    device: str = ""
    label: str = ""
    fstype: str = ""
    capacity: str = ""
    progress: bool = True


@dataclass
class ScanResult:
    root: str
    device: str
    label: str
    fstype: str
    capacity: str
    started: str
    finished: str
    elapsed_seconds: float
    files_scanned: int
    files_skipped: int
    files_unhashed: int
    error_count: int
    errors: list[str]
    hits: list[Hit]
    hash_count: int
    indicator_count: int
    clamav: str

    def to_dict(self) -> dict:
        return asdict(self)
