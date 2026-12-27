"""Structural checks that do not need ClamAV.

These look at program headers, Office packages, PDFs, and encoded blobs.
They only read bytes. They never execute a file.
"""

from __future__ import annotations

import base64
import math
import os
import re
import zipfile
from pathlib import Path

from .models import FileView, Hit

_READ_LIMIT = 1024 * 1024
_PACKER_NAMES = (b"UPX0", b"UPX1", b"UPX2", b"UPX!", b".NDATA", b".PACKED")
_OFFICE_EXTENSIONS = {".docx", ".docm", ".dotm", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm"}
_SCRIPT_EXTENSIONS = {".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta", ".txt"}
_PDF_MARKERS = (b"/JavaScript", b"/JS", b"/OpenAction", b"/Launch", b"/EmbeddedFile")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


def structural_hits(path: Path, info: FileView) -> list[Hit]:
    data = _read_prefix(path, _READ_LIMIT)
    if not data:
        data = info.data
    found: list[Hit] = []
    found.extend(_pe_hits(info, data))
    found.extend(_pdf_hits(info, data))
    found.extend(_rtf_hits(info, data))
    found.extend(_office_hits(path, info))
    found.extend(_hidden_payload_hits(info))
    found.extend(_html_hits(info))
    return found


def _pe_hits(info: FileView, data: bytes) -> list[Hit]:
    if not data.startswith(b"MZ") or len(data) < 0x40:
        return []
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        return []
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        return []
    coff = e_lfanew + 4
    section_count = int.from_bytes(data[coff + 2:coff + 4], "little")
    optional_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    if section_count <= 0 or section_count > 32 or optional_size > 4096:
        return []
    section_off = coff + 20 + optional_size
    packed = False
    writable_executable = False
    dense_code = False
    for index in range(section_count):
        off = section_off + index * 40
        if off + 40 > len(data):
            break
        name = data[off:off + 8].split(b"\0", 1)[0].upper()
        raw_size = int.from_bytes(data[off + 16:off + 20], "little")
        raw_ptr = int.from_bytes(data[off + 20:off + 24], "little")
        chars = int.from_bytes(data[off + 36:off + 40], "little")
        if any(token in name for token in _PACKER_NAMES):
            packed = True
        if chars & 0x20000000 and chars & 0x80000000:
            writable_executable = True
        end = raw_ptr + min(raw_size, 256 * 1024)
        if raw_size >= 256 and 0 <= raw_ptr < len(data) and end <= len(data) and chars & 0x20000000:
            if _entropy(data[raw_ptr:end]) >= 7.2:
                dense_code = True
    hits: list[Hit] = []
    if packed:
        hits.append(_hit(
            info,
            kind="trojan",
            family="Packed-PE",
            severity="high",
            rule="packed-pe",
            detail="This Windows program has a packer section name. Packed programs are common malware containers.",
        ))
    if writable_executable:
        hits.append(_hit(
            info,
            kind="trojan",
            family="Writable-code",
            severity="high",
            rule="wx-section",
            detail="A section in this program is both writable and executable.",
        ))
    if dense_code and not packed:
        hits.append(_hit(
            info,
            kind="suspicious",
            family="Packed-PE",
            severity="medium",
            rule="dense-code",
            detail="An executable section is densely packed, which often means the program is compressed or encrypted.",
        ))
    return hits


def _pdf_hits(info: FileView, data: bytes) -> list[Hit]:
    if info.ext != ".pdf" and not data.startswith(b"%PDF"):
        return []
    if info.ext not in {".pdf", ""} and not data.startswith(b"%PDF"):
        return []
    sample = data[:_READ_LIMIT]
    if not any(marker in sample for marker in _PDF_MARKERS):
        return []
    return [_hit(
        info,
        kind="dropper",
        family="PDF-active",
        severity="high",
        rule="pdf-active",
        detail="This PDF contains JavaScript, an open action, a launch action, or an embedded file.",
    )]


def _rtf_hits(info: FileView, data: bytes) -> list[Hit]:
    if info.ext != ".rtf" and not data.startswith(b"{\\rtf"):
        return []
    sample = data[:_READ_LIMIT]
    if b"\\objupdate" not in sample and b"Equation.3" not in sample:
        return []
    return [_hit(
        info,
        kind="trojan",
        family="RTF-object",
        severity="high",
        rule="rtf-object",
        detail="This RTF document contains an embedded object marker used by document malware.",
    )]


def _office_hits(path: Path, info: FileView) -> list[Hit]:
    if info.ext not in _OFFICE_EXTENSIONS and info.ext not in {".docx", ".xlsx", ".pptx"}:
        return []
    try:
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            with zipfile.ZipFile(handle) as archive:
                names = [item.filename.replace("\\", "/").lower() for item in archive.infolist()[:5000]]
    except (OSError, zipfile.BadZipFile, ValueError):
        return []
    if not any(name.endswith("vbaproject.bin") for name in names):
        return []
    return [_hit(
        info,
        kind="dropper",
        family="Office-macro",
        severity="high",
        rule="office-macro",
        detail="This Office file contains a VBA project, so it can run a macro when opened.",
    )]


def _hidden_payload_hits(info: FileView) -> list[Hit]:
    if info.ext not in _SCRIPT_EXTENSIONS or not info.text:
        return []
    for match in _BASE64.finditer(info.text[:200_000]):
        raw = _decode_base64(match.group(0))
        if raw.startswith(b"MZ") or raw.startswith(b"\x7fELF"):
            return [_hit(
                info,
                kind="dropper",
                family="Hidden-payload",
                severity="high",
                rule="hidden-payload",
                detail="A block of encoded text in this script decodes to a program.",
            )]
    return []


def _html_hits(info: FileView) -> list[Hit]:
    if info.ext not in {".html", ".htm", ".hta"} or not info.text:
        return []
    folded = info.text.casefold()
    if "wscript.shell" in folded or "activexobject" in folded or "shell.application" in folded:
        return [_hit(
            info,
            kind="dropper",
            family="Script-host",
            severity="high",
            rule="script-host",
            detail="This page can start a Windows script host.",
        )]
    return []


def _decode_base64(text: str) -> bytes:
    padded = text + ("=" * ((4 - len(text) % 4) % 4))
    try:
        return base64.b64decode(padded, validate=False)
    except ValueError:
        return b""


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    value = 0.0
    for count in counts:
        if count:
            prob = count / total
            value -= prob * math.log2(prob)
    return value


def _read_prefix(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        return b""
    try:
        with os.fdopen(fd, "rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def _hit(info: FileView, *, kind: str, family: str, severity: str, rule: str, detail: str) -> Hit:
    return Hit(
        path=info.rel,
        kind=kind,
        family=family,
        severity=severity,
        method="structure",
        rule=rule,
        detail=detail,
        sha256=info.sha256,
        md5=info.md5,
        size=info.size,
    )
