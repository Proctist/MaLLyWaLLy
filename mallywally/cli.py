"""Command line for MaLLyWaLLy."""

from __future__ import annotations

import argparse
import shutil
import sys
import time
from pathlib import Path

from . import TOOL_NAME, __version__
from .banner import print_banner
from .detect import list_usb_volumes, try_mount_readonly
from .engine import scan_path
from .models import KINDS, ScanOptions, USBVolume
from .report import render, write_report
from .selftest import run_self_test
from .signatures import default_directory, import_hashes, load_signatures


EPILOG = """
commands:
  (none)                 Scan USB drives that are already plugged in.
                         If none are connected, wait for one.
  watch                  Keep running and scan each USB when it is connected.
  scan [FOLDER]          Scan connected USB drives, or scan FOLDER.
  list                   Show USB drives the system can see.
  signatures             Show loaded hash signatures and indicator rules.
  import-hashes FILE     Add SHA-256 or MD5 signatures from a CSV or text file.
  self-test              Build harmless test files and check detection.

examples:
  python3 mallywally.py
  python3 mallywally.py watch
  python3 mallywally.py scan /media/$USER/USBNAME
  python3 mallywally.py --kind worm --kind trojan scan
  python3 mallywally.py import-hashes hashes.csv
  python3 mallywally.py self-test

Read MaLLyWaLLy.md for a full description of how the scanner works.
""".strip()


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 9):
        print("MaLLyWaLLy needs Python 3.9 or newer.")
        return 2
    parser = _parser()
    args = parser.parse_intermixed_args(argv)
    try:
        return _dispatch(parser, args)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
    except BrokenPipeError:
        return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mallywally.py",
        description="MaLLyWaLLy scans a USB drive for malware signatures when the drive is connected.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=EPILOG,
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    parser.add_argument("command", nargs="?", default="auto", metavar="command")
    parser.add_argument("path", nargs="?", metavar="path")
    parser.add_argument("--signatures", metavar="DIR", help="Folder of hash and indicator JSON files.")
    parser.add_argument("--json", metavar="FILE", type=Path, help="Write the scan report as JSON.")
    parser.add_argument("--clamav", action="store_true", help="Also scan with clamscan when it is installed.")
    parser.add_argument("--no-mount", action="store_true", help="Do not try to mount an unmounted USB.")
    parser.add_argument("--quiet", action="store_true", help="Print findings without the drive summary.")
    parser.add_argument(
        "--kind",
        action="append",
        metavar="KIND",
        help="Only show this kind of malware. Repeat for more than one, for example --kind worm --kind trojan.",
    )
    parser.add_argument("--interval", type=float, default=2.0, help="Seconds between USB checks in watch mode.")
    parser.add_argument(
        "--max-pattern-bytes",
        type=int,
        default=2_000_000,
        help="Maximum bytes read from a script or shortcut for content rules.",
    )
    parser.add_argument(
        "--max-file-mb",
        type=int,
        default=0,
        help="Skip hashing files larger than this many megabytes. 0 means no limit.",
    )
    return parser


def _dispatch(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    command, path = _normalize(parser, args)
    if args.max_pattern_bytes < 1024:
        print("--max-pattern-bytes must be at least 1024.")
        return 2
    if command == "help":
        parser.print_help()
        return 0
    if not _accept_kinds(args):
        return 2
    if not args.quiet:
        _startup_banner(args)
    if command == "list":
        return _list_drives()
    if command == "signatures":
        return _show_signatures(args)
    if command == "self-test":
        return run_self_test(_signature_dir(args))
    if command == "import-hashes":
        return _import(args, path)
    if command == "watch":
        return _watch(args)
    if command == "scan":
        return _scan(args, path)
    return _auto(args)


def _accept_kinds(args: argparse.Namespace) -> bool:
    raw = args.kind or []
    chosen: list[str] = []
    unknown: list[str] = []
    for item in raw:
        for part in item.split(","):
            name = part.strip().casefold()
            if not name:
                continue
            if name not in KINDS:
                unknown.append(name)
            elif name not in chosen:
                chosen.append(name)
    if unknown:
        print("Unknown kind: " + ", ".join(unknown))
        print("Kinds: " + ", ".join(sorted(KINDS)))
        return False
    args.kind = chosen or None
    return True


def _startup_banner(args: argparse.Namespace) -> None:
    folder = _signature_dir(args)
    hash_count = 0
    indicator_count = 0
    if folder.is_dir():
        signatures = load_signatures(folder)
        hash_count = len(signatures.hashes)
        indicator_count = len(signatures.indicators)
    print_banner(hash_count, indicator_count)


def _normalize(parser: argparse.ArgumentParser, args: argparse.Namespace) -> tuple[str, str | None]:
    command = args.command or "auto"
    path = args.path
    known = {"auto", "watch", "scan", "list", "signatures", "import-hashes", "self-test", "help"}
    if command in known:
        return command, path
    if path is None:
        candidate = Path(command).expanduser()
        if command.startswith(("/", ".", "~")) or candidate.exists():
            return "scan", command
    parser.error(
        f"Unknown command '{command}'. "
        "Choose watch, scan, list, signatures, import-hashes, or self-test."
    )
    return "auto", path


def _auto(args: argparse.Namespace) -> int:
    volumes = list_usb_volumes()
    if volumes:
        return _scan_volumes(args, volumes)
    print("No USB drive is connected.")
    return _watch(args)


def _scan(args: argparse.Namespace, path: str | None) -> int:
    if path:
        folder = Path(path).expanduser()
        if not folder.is_dir():
            print(f"Folder not found: {folder}")
            return 2
        signatures = _load_checked(args)
        if signatures is None:
            return 2
        result = scan_path(folder, signatures, _options(args))
        render(result, quiet=args.quiet, kinds=args.kind)
        _maybe_write(args, [result], stamp=False)
        return 1 if result.hits else 0
    volumes = list_usb_volumes()
    if not volumes:
        print("No USB drive is connected.")
        return 0
    return _scan_volumes(args, volumes)


def _scan_volumes(args: argparse.Namespace, volumes: list[USBVolume]) -> int:
    signatures = _load_checked(args)
    if signatures is None:
        return 2
    results = []
    failed = 0
    told_missing = False
    for volume in volumes:
        mount, told_missing = _ensure_mount(volume, args, told_missing)
        if mount is None:
            failed += 1
            continue
        try:
            result = scan_path(Path(mount), signatures, _options(args, volume))
        except OSError as exc:
            print(f"Scan failed for {mount}: {exc}")
            failed += 1
            continue
        results.append(result)
        render(result, quiet=args.quiet, kinds=args.kind)
        if volume is not volumes[-1]:
            print()
    if args.json and results:
        _maybe_write(args, results, stamp=False)
    if not results:
        return 2 if failed else 0
    if len(results) > 1:
        total = sum(len(item.hits) for item in results)
        print()
        print(f"Drives scanned  {len(results)}")
        print(f"Total findings  {total}")
    return 1 if any(item.hits for item in results) else 0


def _watch(args: argparse.Namespace) -> int:
    print(f"{TOOL_NAME} is watching for USB drives.")
    print("Plug in a drive to scan it. Press Ctrl+C to stop.")
    signatures = _load_checked(args)
    if signatures is None:
        return 2
    interval = args.interval if args.interval >= 0.5 else 0.5
    known: dict[str, str] = {}
    scanned: set[tuple[str, str]] = set()
    mount_tried: set[str] = set()
    unmounted_note: set[str] = set()
    told_missing = False
    exit_code = 0
    while True:
        volumes = list_usb_volumes()
        present: set[str] = set()
        for volume in volumes:
            ident = volume.uuid or volume.device
            present.add(ident)
            if ident not in known:
                label = volume.label or "unlabeled"
                print(f"USB connected  {volume.device}  {label}  {volume.size or '-'}")
                known[ident] = volume.device
            mount = volume.mountpoint
            if not mount and not args.no_mount and ident not in mount_tried:
                mount_tried.add(ident)
                if shutil.which("udisksctl") is None:
                    if not told_missing:
                        print("udisksctl is not installed, so MaLLyWaLLy cannot mount drives.")
                        print("Mount the USB yourself. The scan starts when a mount point appears.")
                        told_missing = True
                else:
                    print(f"Mounting {volume.device} read-only...")
                    mount = try_mount_readonly(volume.device)
                    if mount:
                        print(f"Mounted {volume.device} at {mount}")
            if not mount:
                if ident not in unmounted_note:
                    print(f"{volume.device} is not mounted yet. MaLLyWaLLy will scan it when it is mounted.")
                    unmounted_note.add(ident)
                continue
            key = (ident, mount)
            if key in scanned:
                continue
            try:
                result = scan_path(Path(mount), signatures, _options(args, volume))
            except OSError as exc:
                print(f"Scan failed for {mount}: {exc}")
                continue
            render(result, quiet=args.quiet, kinds=args.kind)
            _maybe_write(args, [result], stamp=True)
            scanned.add(key)
            if result.hits:
                exit_code = 1
        for ident in list(known):
            if ident not in present:
                print(f"USB removed  {known[ident]}")
                del known[ident]
                mount_tried.discard(ident)
                unmounted_note.discard(ident)
                scanned = {item for item in scanned if item[0] != ident}
        time.sleep(interval)
    return exit_code


def _ensure_mount(volume: USBVolume, args: argparse.Namespace, told_missing: bool) -> tuple[str | None, bool]:
    if volume.mountpoint:
        return volume.mountpoint, told_missing
    if args.no_mount:
        print(f"{volume.device} is not mounted, so it was not scanned.")
        return None, told_missing
    if shutil.which("udisksctl") is None:
        if not told_missing:
            print("udisksctl is not installed, so MaLLyWaLLy cannot mount drives.")
            print("Mount the USB yourself, then run the scan again.")
            told_missing = True
        print(f"{volume.device} is not mounted, so it was not scanned.")
        return None, told_missing
    print(f"Mounting {volume.device} read-only...")
    mount = try_mount_readonly(volume.device)
    if mount is None:
        print(f"Could not mount {volume.device}.")
        print(f"You can mount it with: udisksctl mount -b {volume.device} --options ro")
    return mount, told_missing


def _list_drives() -> int:
    volumes = list_usb_volumes()
    if not volumes:
        print("No USB drive is connected.")
        return 0
    for volume in volumes:
        label = volume.label or "unlabeled"
        mounted = volume.mountpoint or "(not mounted)"
        print(f"{volume.device}  {label}  {volume.size or '-'}  {volume.fstype or '-'}  {mounted}")
    return 0


def _show_signatures(args: argparse.Namespace) -> int:
    signatures = _load_checked(args)
    if signatures is None:
        return 2
    print(f"Hash signatures  {len(signatures.hashes)}")
    for record in signatures.hashes:
        digest = record.sha256 or record.md5
        print(f"  {digest}  {record.kind:<12} {record.family}  {record.name}")
    print(f"Indicators       {len(signatures.indicators)}")
    for rule in signatures.indicators:
        print(f"  {rule.id:<28} {rule.severity:<10} {rule.kind:<14} {rule.family}")
    return 0


def _import(args: argparse.Namespace, path: str | None) -> int:
    if not path:
        print("Give a CSV or text file of hashes.")
        return 2
    source = Path(path).expanduser()
    if not source.is_file():
        print(f"File not found: {source}")
        return 2
    destination_root = _signature_dir(args)
    try:
        new_count, updated, skipped, dest = import_hashes(source, destination_root)
    except OSError as exc:
        print(f"Could not import hashes: {exc}")
        return 2
    print(
        f"Saved {new_count + updated} signatures to {dest} "
        f"({new_count} new, {updated} updated, {skipped} skipped)."
    )
    return 0 if new_count or updated else 1


def _options(args: argparse.Namespace, volume: USBVolume | None = None) -> ScanOptions:
    max_file = args.max_file_mb * 1024 * 1024 if args.max_file_mb and args.max_file_mb > 0 else None
    return ScanOptions(
        max_pattern_bytes=args.max_pattern_bytes,
        max_file_bytes=max_file,
        use_clamav=bool(args.clamav),
        device=volume.device if volume else "",
        label=volume.label if volume else "",
        fstype=volume.fstype if volume else "",
        capacity=volume.size if volume else "",
        progress=not args.quiet,
    )


def _signature_dir(args: argparse.Namespace) -> Path:
    if args.signatures:
        return Path(args.signatures).expanduser().resolve()
    return default_directory()


def _load_checked(args: argparse.Namespace):
    folder = _signature_dir(args)
    if not folder.is_dir():
        print(f"Signature folder not found: {folder}")
        return None
    signatures = load_signatures(folder)
    for warning in signatures.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return signatures


def _maybe_write(args: argparse.Namespace, results: list, stamp: bool) -> None:
    if not args.json:
        return
    try:
        target = write_report(args.json, results, stamp=stamp)
    except OSError as exc:
        print(f"Could not write the report: {exc}")
        return
    print(f"Report written to {target}")
