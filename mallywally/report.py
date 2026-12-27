"""Print a scan result and write it as JSON."""

from __future__ import annotations

import json
import os
import sys
import textwrap
import time
from pathlib import Path

from . import TOOL_NAME, __version__
from .models import Hit, ScanResult, format_size


_COLORS = {
    "critical": "1;31",
    "high": "0;31",
    "medium": "0;33",
    "low": "0;36",
    "info": "0;34",
}


def render(result: ScanResult, quiet: bool = False, kinds: list[str] | None = None) -> None:
    selected = {kind.casefold() for kind in kinds} if kinds else set()
    shown = [hit for hit in result.hits if not selected or hit.kind.casefold() in selected]
    if not quiet:
        _summary(result)
        print()
    if selected:
        print("Showing    " + ", ".join(sorted(selected)))
        print()

    if not shown:
        if selected and result.hits:
            print("Result     none of the selected kinds")
            print("No file matched " + ", ".join(sorted(selected)) + ".")
        else:
            print("Result     clean")
            print("No signatures matched.")
            print("Unknown malware can still be on the drive.")
    else:
        _findings(shown)
        print()
        _kinds(shown)
        print()
        print("Review these files before opening them.")

    if result.error_count:
        print()
        _heading("Read errors")
        for message in result.errors[:8]:
            print(f"  {message}")
        remaining = result.error_count - min(result.error_count, 8)
        if remaining:
            print(f"  and {remaining} more")


def write_report(path: Path, results: list[ScanResult], stamp: bool = False) -> Path:
    target = path
    if stamp:
        token = time.strftime("%Y%m%d-%H%M%S")
        suffix = path.suffix or ".json"
        target = path.with_name(f"{path.stem}-{token}{suffix}")
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "tool": TOOL_NAME,
        "version": __version__,
        "scans": [result.to_dict() for result in results],
    }
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def _summary(result: ScanResult) -> None:
    _heading("Scan")
    _pair("Device", result.device or "-", "Files", str(result.files_scanned))
    _pair("Label", result.label or "-", "Skipped", str(result.files_skipped))
    _pair("Capacity", result.capacity or "-", "Time", _elapsed(result.elapsed_seconds))
    _pair("Filesystem", result.fstype or "-", "Findings", str(len(result.hits)))
    _pair("Hash DB", str(result.hash_count), "Rules", str(result.indicator_count))
    _pair("ClamAV", result.clamav, "Errors", str(result.error_count))
    if result.files_unhashed:
        _field("Unhashed", str(result.files_unhashed))
    _field("Mount", result.root)


def _findings(hits: list[Hit]) -> None:
    groups = _files(hits)
    _heading(f"Findings  ({len(groups)} files, {len(hits)} matches)")
    ranked = {"critical": [], "high": [], "medium": [], "low": [], "info": []}
    for path, group in groups:
        worst = min(group, key=lambda hit: _SEVERITY_RANK.get(hit.severity, 9)).severity
        ranked.setdefault(worst, []).append((path, group))
    number = 1
    for severity in ("critical", "high", "medium", "low", "info"):
        files = ranked.get(severity) or []
        if not files:
            continue
        print(_paint(f"  {severity.upper()}  ({len(files)})", _COLORS.get(severity, "0")))
        for path, group in files:
            first = group[0]
            print(f"  {number:>2}. {path}")
            _field("Size", format_size(first.size), indent=6)
            if first.sha256:
                _field("SHA-256", first.sha256, indent=6)
            if first.md5:
                _field("MD5", first.md5, indent=6)
            for hit in group:
                verdict = f"{hit.severity.upper():<8} {hit.kind:<12} {hit.family}"
                print("      " + _paint(verdict, _COLORS.get(hit.severity, "0")))
                print(f"      {hit.method} · {hit.rule}")
                wrapped = textwrap.fill(
                    hit.detail,
                    width=76,
                    initial_indent="      ",
                    subsequent_indent="      ",
                )
                print(wrapped)
            number += 1
            print()


def _kinds(hits: list[Hit]) -> None:
    _heading("By kind")
    files: dict[str, list[str]] = {}
    for hit in hits:
        paths = files.setdefault(hit.kind, [])
        if hit.path not in paths:
            paths.append(hit.path)
    for kind in sorted(files):
        paths = files[kind]
        print(f"  {kind}  ({len(paths)})")
        for path in paths:
            print(f"    {path}")


def _files(hits: list[Hit]) -> list[tuple[str, list[Hit]]]:
    groups: list[tuple[str, list[Hit]]] = []
    index: dict[str, list[Hit]] = {}
    for hit in hits:
        bucket = index.get(hit.path)
        if bucket is None:
            bucket = []
            index[hit.path] = bucket
            groups.append((hit.path, bucket))
        bucket.append(hit)
    return groups


def _heading(title: str) -> None:
    print(_paint(title, "1"))
    print("─" * min(72, max(len(title), 12)))


def _pair(left: str, left_value: str, right: str, right_value: str) -> None:
    print(f"  {left:<12}{left_value:<28}{right:<12}{right_value}")


def _field(label: str, value: str, indent: int = 2) -> None:
    pad = " " * indent
    print(f"{pad}{label:<12}{value}")


_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _elapsed(seconds: float) -> str:
    if seconds < 10:
        return f"{seconds:.2f}s"
    return f"{seconds:.1f}s"


def _paint(text: str, code: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"\033[{code}m{text}\033[0m"
