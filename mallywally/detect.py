"""Find USB drives on Linux and mount them read-only when asked."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from .models import USBVolume, format_size


def list_usb_volumes() -> list[USBVolume]:
    try:
        return _dedupe(_from_lsblk())
    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError, TypeError):
        try:
            return _dedupe(_from_sysfs())
        except (OSError, ValueError):
            return []


def try_mount_readonly(device: str) -> str | None:
    udisks = shutil.which("udisksctl")
    if udisks is None:
        return None
    for options in ("ro,noexec,nodev,nosuid", "ro"):
        try:
            proc = subprocess.run(
                [udisks, "mount", "-b", device, "--options", options],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return None
        mount = _mount_from_udisks((proc.stdout or "") + "\n" + (proc.stderr or ""))
        if proc.returncode == 0 and mount:
            return mount
        if proc.returncode == 0:
            break
        text = ((proc.stdout or "") + (proc.stderr or "")).lower()
        if any(word in text for word in ("unrecognized", "invalid", "not allowed", "unknown option")):
            continue
        break
    for volume in list_usb_volumes():
        if volume.device == device and volume.mountpoint:
            return volume.mountpoint
    return None


def _mount_from_udisks(text: str) -> str | None:
    for line in text.splitlines():
        if " at " not in line:
            continue
        found = line.split(" at ", 1)[1].strip().rstrip(".")
        if found.startswith("/"):
            return found
    return None


def _from_lsblk() -> list[USBVolume]:
    proc = subprocess.run(
        [
            "lsblk",
            "-J",
            "-b",
            "-o",
            "NAME,KNAME,TRAN,TYPE,MOUNTPOINT,LABEL,SIZE,FSTYPE,UUID",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise OSError(proc.stderr.strip() or "lsblk failed")
    data = json.loads(proc.stdout or "{}")
    if not isinstance(data, dict):
        raise ValueError("lsblk did not return a JSON object")
    volumes: list[USBVolume] = []
    _walk_block(data.get("blockdevices") or [], "", "", volumes)
    return volumes


def _walk_block(nodes: object, inherited_tran: str, inherited_disk: str, volumes: list[USBVolume]) -> None:
    if not isinstance(nodes, list):
        return
    for node in nodes:
        if not isinstance(node, dict):
            continue
        name = str(node.get("kname") or node.get("name") or "")
        tran = str(node.get("tran") or inherited_tran or "")
        kind = str(node.get("type") or "")
        disk = inherited_disk
        if kind == "disk" and name:
            disk = "/dev/" + name
        children = node.get("children") or []
        if tran.lower() == "usb" and not children and kind in {"part", "disk"} and name:
            volumes.append(
                USBVolume(
                    device="/dev/" + name,
                    disk=disk or ("/dev/" + name),
                    label=str(node.get("label") or ""),
                    size=_size_label(node.get("size")),
                    fstype=str(node.get("fstype") or ""),
                    mountpoint=_mountpoint(node),
                    uuid=str(node.get("uuid") or ""),
                )
            )
        if children:
            _walk_block(children, tran, disk, volumes)


def _mountpoint(node: dict) -> str | None:
    point = node.get("mountpoint")
    if isinstance(point, str) and point:
        return point
    points = node.get("mountpoints") or []
    if isinstance(points, list):
        for item in points:
            if isinstance(item, str) and item:
                return item
    return None


def _size_label(raw: object) -> str:
    if isinstance(raw, int):
        return format_size(raw)
    if isinstance(raw, str) and raw.isdigit():
        return format_size(int(raw))
    if raw:
        return str(raw)
    return ""


def _from_sysfs() -> list[USBVolume]:
    mounts = _read_mounts()
    block = Path("/sys/block")
    if not block.is_dir():
        return []
    volumes: list[USBVolume] = []
    for disk in sorted(block.iterdir()):
        if not _is_usb(disk.name):
            continue
        parts = _partitions(disk.name) or [disk.name]
        for part in parts:
            device = "/dev/" + part
            if not Path(device).exists():
                continue
            mount, fstype = mounts.get(device, (None, ""))
            volumes.append(
                USBVolume(
                    device=device,
                    disk="/dev/" + disk.name,
                    label=_by_link_name("by-label", device),
                    size=_sysfs_size(disk.name, part),
                    fstype=fstype,
                    mountpoint=mount,
                    uuid=_by_link_name("by-uuid", device),
                )
            )
    return volumes


def _is_usb(disk: str) -> bool:
    try:
        real = Path(os.path.realpath(f"/sys/block/{disk}"))
    except OSError:
        return False
    return any(part.startswith("usb") for part in real.parts)


def _partitions(disk: str) -> list[str]:
    root = Path("/sys/block") / disk
    names = []
    if not root.is_dir():
        return names
    for child in sorted(root.iterdir()):
        if child.name.startswith(disk) and child.name != disk and (child / "dev").exists():
            names.append(child.name)
    return names


def _sysfs_size(disk: str, part: str) -> str:
    path = Path("/sys/block") / disk / part / "size"
    if part == disk:
        path = Path("/sys/block") / disk / "size"
    try:
        sectors = int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return ""
    return format_size(sectors * 512)


def _read_mounts() -> dict[str, tuple[str | None, str]]:
    result: dict[str, tuple[str | None, str]] = {}
    try:
        text = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result
    for line in text.splitlines():
        bits = line.split()
        if len(bits) < 3 or not bits[0].startswith("/dev/"):
            continue
        result[bits[0]] = (_unescape_mount(bits[1]), bits[2])
    return result


def _unescape_mount(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _by_link_name(folder_name: str, device: str) -> str:
    folder = Path("/dev/disk") / folder_name
    if not folder.is_dir():
        return ""
    wanted = Path(device)
    for entry in folder.iterdir():
        try:
            if entry.resolve() == wanted:
                return _udev_unescape(entry.name)
        except OSError:
            continue
    return ""


def _udev_unescape(name: str) -> str:
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda match: chr(int(match.group(1), 16)), name)


def _dedupe(volumes: list[USBVolume]) -> list[USBVolume]:
    seen: set[str] = set()
    unique: list[USBVolume] = []
    for volume in volumes:
        if volume.device in seen:
            continue
        seen.add(volume.device)
        unique.append(volume)
    return unique
