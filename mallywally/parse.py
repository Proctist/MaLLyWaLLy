"""Extra checks for disguised files, autorun, shortcuts, and USB layout."""

from __future__ import annotations

import re

from .models import FileView, Hit, severity_rank


CODE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".sys", ".drv", ".com", ".pif", ".cpl", ".ocx",
    ".msi", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".py", ".pyc", ".sh", ".bash", ".pl", ".rb",
    ".php", ".elf", ".so", ".bin", ".run", ".appimage", ".desktop", ".efi",
}

HIGH_DISGUISE = {
    ".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm",
    ".ppt", ".pptx", ".pptm", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp",
    ".mp3", ".mp4", ".avi", ".mkv", ".wav",
    ".zip", ".rar", ".7z",
    ".txt",
}

ROOT_PROGRAMS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".js", ".jse",
    ".ps1", ".hta", ".msi", ".dll", ".cpl", ".jar",
}

LAUNCHERS = (
    "powershell.exe",
    "powershell",
    "cmd.exe",
    "mshta.exe",
    "mshta",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
)

DESKTOP_NEEDLES = (
    "python3 -c",
    "python -c",
    "bash -c",
    "perl -e",
    "sh -c",
    "curl ",
    "wget ",
)


def header_hit(info: FileView) -> Hit | None:
    if info.ext in CODE_EXTENSIONS:
        return None
    header = info.header
    if header.startswith(b"MZ"):
        family, kind, rule, what = "Disguised-PE", "trojan", "header-pe", "a Windows program"
    elif header.startswith(b"\x7fELF"):
        family, kind, rule, what = "Disguised-ELF", "trojan", "header-elf", "a Linux program"
    elif header.startswith(b"#!"):
        family, kind, rule, what = "Disguised-script", "dropper", "header-script", "a script"
    else:
        return None

    if family == "Disguised-script" and info.ext in {".txt", ".md", ".csv", ".log"}:
        severity = "medium"
    elif info.ext in HIGH_DISGUISE or info.ext == "":
        severity = "high"
    else:
        severity = "medium"
    shown = info.ext or "no extension"
    return _hit(
        info,
        kind=kind,
        family=family,
        severity=severity,
        method="header",
        rule=rule,
        detail=f"The file has {shown}, and its header is {what}.",
    )


def refine(existing: list[Hit], info: FileView) -> list[Hit]:
    extra: list[Hit] = []
    _autorun(existing, extra, info)
    _desktop_ini(extra, info)
    _scf(existing, extra, info)
    _shortcut(extra, info)
    _desktop_file(extra, info)
    _recycler(extra, info)
    _root_program(existing, extra, info)
    return extra


def _autorun(existing: list[Hit], extra: list[Hit], info: FileView) -> None:
    if info.name.casefold() != "autorun.inf":
        return
    targets = _autorun_targets(info.text)
    if not targets:
        return
    detail = "The autorun file launches " + ", ".join(targets) + "."
    if not _upgrade(existing, info.rel, "USB-autorun", "critical", detail):
        extra.append(
            _hit(
                info,
                kind="worm",
                family="USB-autorun",
                severity="critical",
                method="layout",
                rule="autorun-launch",
                detail=detail,
            )
        )


def _autorun_targets(text: str) -> list[str]:
    targets: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        match = re.match(r"(?i)(?:open|shellexecute|action|shell\\open\\command)\s*=\s*(.+)", line)
        if not match:
            continue
        target = match.group(1).strip().strip('"').strip("'")
        if target and target not in targets:
            targets.append(_shorten(target))
    return targets


def _desktop_ini(extra: list[Hit], info: FileView) -> None:
    if info.name.casefold() != "desktop.ini":
        return
    for raw in info.text.splitlines():
        match = re.match(r"(?i)(?:iconfile|iconresource)\s*=\s*(.+)", raw.strip())
        if not match:
            continue
        target = match.group(1).split(",")[0].strip().strip('"')
        suffix = _suffix(target)
        if suffix not in {".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1"}:
            continue
        extra.append(
            _hit(
                info,
                kind="worm",
                family="Icon-spoof",
                severity="high",
                method="layout",
                rule="icon-spoof",
                detail=f"The folder icon points at {target}, which is a program.",
            )
        )
        return


def _scf(existing: list[Hit], extra: list[Hit], info: FileView) -> None:
    if info.ext != ".scf":
        return
    match = re.search(r"\\\\[^\r\n\"]+", info.text)
    if not match:
        return
    detail = (
        f"The shortcut points at a network path ({match.group(0)}), "
        "which is a common removable-drive lure."
    )
    if not _upgrade(existing, info.rel, "SCF-lure", "high", detail):
        extra.append(
            _hit(
                info,
                kind="infostealer",
                family="SCF-lure",
                severity="high",
                method="layout",
                rule="scf-unc",
                detail=detail,
            )
        )


def _shortcut(extra: list[Hit], info: FileView) -> None:
    if info.ext not in {".lnk", ".url"}:
        return
    folded = info.text.casefold()
    for name in LAUNCHERS:
        if name in folded:
            extra.append(
                _hit(
                    info,
                    kind="dropper",
                    family="Shortcut-launcher",
                    severity="high",
                    method="layout",
                    rule="shortcut-launcher",
                    detail=f"The shortcut launches {name}.",
                )
            )
            return


def _desktop_file(extra: list[Hit], info: FileView) -> None:
    if info.ext != ".desktop":
        return
    folded = info.text.casefold()
    for needle in DESKTOP_NEEDLES:
        if needle in folded:
            extra.append(
                _hit(
                    info,
                    kind="dropper",
                    family="Desktop-launcher",
                    severity="high",
                    method="layout",
                    rule="desktop-launcher",
                    detail=f"The desktop entry runs a command through {needle.strip()}.",
                )
            )
            return


def _recycler(extra: list[Hit], info: FileView) -> None:
    folders = info.rel.split("/")[:-1]
    if not any(folder.casefold() in {"recycler", "recycled"} for folder in folders):
        return
    if info.ext not in ROOT_PROGRAMS:
        return
    extra.append(
        _hit(
            info,
            kind="worm",
            family="Recycler-drop",
            severity="medium",
            method="layout",
            rule="recycler-drop",
            detail="A program is inside a recycler folder, a layout used by older USB worms.",
        )
    )


def _root_program(existing: list[Hit], extra: list[Hit], info: FileView) -> None:
    if not info.at_root or info.ext not in ROOT_PROGRAMS:
        return
    if any(hit.path == info.rel for hit in existing + extra):
        return
    extra.append(
        _hit(
            info,
            kind="suspicious",
            family="Root-program",
            severity="low",
            method="layout",
            rule="root-program",
            detail="A program file is in the root of the drive.",
        )
    )


def _upgrade(existing: list[Hit], path: str, family: str, severity: str, detail: str) -> bool:
    found = False
    for hit in existing:
        if hit.path == path and hit.family == family:
            found = True
            if severity_rank(severity) < severity_rank(hit.severity):
                hit.severity = severity
            hit.detail = detail
    return found


def _hit(
    info: FileView,
    *,
    kind: str,
    family: str,
    severity: str,
    method: str,
    rule: str,
    detail: str,
    path: str | None = None,
) -> Hit:
    return Hit(
        path=path or info.rel,
        kind=kind,
        family=family,
        severity=severity,
        method=method,
        rule=rule,
        detail=detail,
        sha256=info.sha256,
        md5=info.md5,
        size=info.size,
    )


def _suffix(value: str) -> str:
    name = value.replace("\\", "/").rstrip("/").split("/")[-1]
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[1].casefold()


def _shorten(value: str, limit: int = 180) -> str:
    compact = " ".join(value.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."
