"""Load hash signatures and indicator rules from JSON files."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

from .models import (
    KINDS,
    SEVERITIES,
    HashRecord,
    Indicator,
    SignatureSet,
)


def default_directory() -> Path:
    return Path(__file__).resolve().parent.parent / "signatures"


def hash_kind(value: str) -> str | None:
    token = value.strip().lower()
    if len(token) in {32, 64} and all(c in "0123456789abcdef" for c in token):
        return "sha256" if len(token) == 64 else "md5"
    return None


def load_signatures(directory: Path) -> SignatureSet:
    warnings: list[str] = []
    hashes: list[HashRecord] = []
    indicators: list[Indicator] = []

    if not directory.is_dir():
        warnings.append(f"Signature folder not found: {directory}")
        return SignatureSet([], {}, {}, [], warnings)

    files = []
    main = directory / "hashes.json"
    if main.is_file():
        files.append(main)
    custom = directory / "custom"
    if custom.is_dir():
        files.extend(sorted(path for path in custom.glob("*.json") if path.is_file()))

    for path in files:
        hashes.extend(_load_hash_file(path, warnings))

    rules_path = directory / "indicators.json"
    if rules_path.is_file():
        indicators.extend(_load_indicator_file(rules_path, warnings))
    else:
        warnings.append("indicators.json is missing. Filename and content rules were not loaded.")

    by_sha256: dict[str, HashRecord] = {}
    by_md5: dict[str, HashRecord] = {}
    unique: list[HashRecord] = []
    seen: set[tuple[str, str]] = set()
    for record in hashes:
        key = (record.sha256, record.md5)
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)
        if record.sha256:
            by_sha256[record.sha256] = record
        if record.md5:
            by_md5[record.md5] = record

    return SignatureSet(unique, by_sha256, by_md5, indicators, warnings)


def import_hashes(source: Path, signature_dir: Path) -> tuple[int, int, int, Path]:
    """Merge hashes from a CSV or text file. Returns new, updated, skipped, destination."""
    text = source.read_text(encoding="utf-8-sig", errors="replace")
    rows, skipped = _parse_import_rows(text)
    dest_dir = signature_dir / "custom"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / "imported.json"

    existing: dict[str, HashRecord] = {}
    if dest.is_file():
        for record in _load_hash_file(dest, []):
            key = record.sha256 or ("md5:" + record.md5)
            existing[key] = record

    new_count = 0
    updated = 0
    for record in rows:
        key = record.sha256 or ("md5:" + record.md5)
        if key in existing:
            updated += 1
        else:
            new_count += 1
        existing[key] = record

    payload = {
        "about": "Imported by MaLLyWaLLy. You can edit this file.",
        "hashes": [
            {
                "sha256": record.sha256,
                "md5": record.md5,
                "name": record.name,
                "family": record.family,
                "kind": record.kind,
                "severity": record.severity,
                "description": record.description,
            }
            for _, record in sorted(existing.items())
        ],
    }
    dest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return new_count, updated, skipped, dest


def _parse_import_rows(text: str) -> tuple[list[HashRecord], int]:
    skipped = 0
    records: list[HashRecord] = []
    first = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            first = stripped
            break
    if not first:
        return [], 0

    token = first.split(",")[0].strip()
    has_header = "sha256" in first.lower() or (
        "md5" in first.lower() and hash_kind(token) is None
    )
    if has_header:
        reader = csv.DictReader(io.StringIO(text))
        raw_rows = []
        for row in reader:
            raw_rows.append({(key or "").strip().lower(): (value or "").strip() for key, value in row.items()})
    else:
        raw_rows = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = [part.strip() for part in next(csv.reader([stripped]))]
            while len(parts) < 6:
                parts.append("")
            raw_rows.append(
                {
                    "sha256": parts[0],
                    "name": parts[1],
                    "kind": parts[2],
                    "family": parts[3],
                    "severity": parts[4],
                    "description": parts[5],
                }
            )

    for row in raw_rows:
        record = _record_from_row(row)
        if record is None:
            skipped += 1
            continue
        records.append(record)
    return records, skipped


def _record_from_row(row: dict[str, str]) -> HashRecord | None:
    sha = (row.get("sha256") or row.get("hash") or "").strip().lower()
    md5 = (row.get("md5") or "").strip().lower()
    if hash_kind(sha) == "md5" and not md5:
        md5 = sha
        sha = ""
    if hash_kind(sha) != "sha256":
        sha = ""
    if hash_kind(md5) != "md5":
        md5 = ""
    if not sha and not md5:
        return None

    kind = (row.get("kind") or "suspicious").strip().lower() or "suspicious"
    severity = (row.get("severity") or "high").strip().lower() or "high"
    if kind not in KINDS or severity not in SEVERITIES:
        return None

    name = (row.get("name") or "").strip() or (sha[:12] if sha else md5[:12])
    family = (row.get("family") or "").strip() or "Imported"
    description = (row.get("description") or "").strip() or "Imported hash signature."
    return HashRecord(sha, md5, name, family, kind, severity, description)


def _load_hash_file(path: Path, warnings: list[str]) -> list[HashRecord]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"{path.name}: {exc}")
        return []

    if isinstance(data, dict):
        rows = data.get("hashes") or []
    elif isinstance(data, list):
        rows = data
    else:
        warnings.append(f"{path.name}: expected a list or an object with a hashes list")
        return []

    records: list[HashRecord] = []
    for index, item in enumerate(rows, start=1):
        if not isinstance(item, dict):
            warnings.append(f"{path.name}: hash {index} is not an object")
            continue
        record = _record_from_mapping(item)
        if record is None:
            warnings.append(f"{path.name}: hash {index} was skipped")
            continue
        records.append(record)
    return records


def _record_from_mapping(item: dict) -> HashRecord | None:
    row = {str(key).lower(): "" if value is None else str(value) for key, value in item.items()}
    return _record_from_row(row)


def _load_indicator_file(path: Path, warnings: list[str]) -> list[Indicator]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"{path.name}: {exc}")
        return []
    if not isinstance(data, dict):
        warnings.append(f"{path.name}: expected an object of rule lists")
        return []

    sections = {
        "filename": "regex",
        "names": "names",
        "extensions": "extensions",
        "content": "regex",
    }
    indicators: list[Indicator] = []
    for where, needed in sections.items():
        entries = data.get(where) or []
        if not isinstance(entries, list):
            warnings.append(f"{path.name}: '{where}' is not a list")
            continue
        for item in entries:
            indicator = _build_indicator(item, where, needed, path, warnings)
            if indicator is not None:
                indicators.append(indicator)
    return indicators


def _build_indicator(item: object, where: str, needed: str, path: Path, warnings: list[str]) -> Indicator | None:
    if not isinstance(item, dict):
        warnings.append(f"{path.name}: a {where} rule is not an object")
        return None
    rule_id = str(item.get("id") or "").strip()
    kind = str(item.get("kind") or "").strip().lower()
    family = str(item.get("family") or "").strip()
    severity = str(item.get("severity") or "").strip().lower()
    description = str(item.get("description") or "").strip()
    if not rule_id or not family or not description:
        warnings.append(f"{path.name}: a {where} rule is missing id, family, or description")
        return None
    if kind not in KINDS or severity not in SEVERITIES:
        warnings.append(f"{path.name}: rule {rule_id} has an unknown kind or severity")
        return None

    pattern = None
    names: set[str] = set()
    extensions: set[str] = set()
    if needed == "regex":
        raw = item.get("regex")
        if not isinstance(raw, str) or not raw:
            warnings.append(f"{path.name}: rule {rule_id} is missing a regex")
            return None
        try:
            pattern = re.compile(raw)
        except re.error as exc:
            warnings.append(f"{path.name}: rule {rule_id} has an invalid regex ({exc})")
            return None
        extensions = _extensions(item.get("extensions"))
    elif needed == "names":
        names = {name.casefold() for name in _strings(item.get("names")) if name.strip()}
        if not names:
            warnings.append(f"{path.name}: rule {rule_id} is missing names")
            return None
    else:
        extensions = _extensions(item.get("extensions"))
        if not extensions:
            warnings.append(f"{path.name}: rule {rule_id} is missing extensions")
            return None

    return Indicator(
        id=rule_id,
        where=where,
        kind=kind,
        family=family,
        severity=severity,
        description=description,
        regex=pattern,
        names=names,
        extensions=extensions,
    )


def _strings(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def _extensions(value: object) -> set[str]:
    found = set()
    for item in _strings(value):
        ext = item.strip().casefold()
        if not ext:
            continue
        if not ext.startswith("."):
            ext = "." + ext
        found.add(ext)
    return found
