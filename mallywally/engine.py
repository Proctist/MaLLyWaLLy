"""Walk a folder, hash files, and match them against signatures."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .eicar import marker
from .models import (
    FileView,
    Hit,
    ScanOptions,
    ScanResult,
    SignatureSet,
    format_size,
    severity_rank,
)
from .parse import header_hit, refine
from .structure import structural_hits


ARCHIVE_EXTENSIONS = {".zip", ".jar", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}
ARCHIVE_LIMIT = 50 * 1024 * 1024
SPECIAL_NAMES = {"autorun.inf", "desktop.ini"}
SPECIAL_EXTENSIONS = {".scf", ".url", ".lnk", ".inf", ".desktop"}


class Scanner:
    def __init__(self, root: Path, signatures: SignatureSet, options: ScanOptions) -> None:
        self.root = root
        self.signatures = signatures
        self.options = options
        self.hits: list[Hit] = []
        self._seen: set[tuple[str, str, str, str]] = set()
        self.files_scanned = 0
        self.files_skipped = 0
        self.files_unhashed = 0
        self.error_count = 0
        self.errors: list[str] = []
        self.clamav = "off"
        self._last_progress = 0.0
        self._progress_name = ""
        self.filename_rules = [item for item in signatures.indicators if item.where == "filename"]
        self.name_rules = [item for item in signatures.indicators if item.where == "names"]
        self.extension_rules = [item for item in signatures.indicators if item.where == "extensions"]
        self.content_rules = [item for item in signatures.indicators if item.where == "content"]
        self.content_exts: set[str] = set()
        for rule in self.content_rules:
            self.content_exts.update(rule.extensions)

    def run(self) -> ScanResult:
        started_at = _now()
        clock = time.perf_counter()
        try:
            for path in self._files():
                self._inspect(path)
            if self.options.use_clamav:
                self._clamav()
        finally:
            self._end_progress()
        self.hits.sort(key=lambda hit: (severity_rank(hit.severity), hit.path, hit.family, hit.rule))
        elapsed = round(time.perf_counter() - clock, 3)
        return ScanResult(
            root=str(self.root),
            device=self.options.device,
            label=self.options.label,
            fstype=self.options.fstype,
            capacity=self.options.capacity,
            started=started_at,
            finished=_now(),
            elapsed_seconds=elapsed,
            files_scanned=self.files_scanned,
            files_skipped=self.files_skipped,
            files_unhashed=self.files_unhashed,
            error_count=self.error_count,
            errors=list(self.errors),
            hits=self.hits,
            hash_count=len(self.signatures.hashes),
            indicator_count=len(self.signatures.indicators),
            clamav=self.clamav,
        )

    def _files(self):
        root_dev = self.root.stat().st_dev

        def onerror(err: OSError) -> None:
            self._error(str(err))

        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False, onerror=onerror):
            kept = []
            for name in dirnames:
                candidate = Path(dirpath) / name
                try:
                    info = candidate.lstat()
                except OSError as exc:
                    self._error(f"{candidate}: {exc.strerror or exc}")
                    continue
                if stat.S_ISLNK(info.st_mode) or info.st_dev != root_dev:
                    self.files_skipped += 1
                    continue
                kept.append(name)
            dirnames[:] = kept
            for name in filenames:
                yield Path(dirpath) / name

    def _inspect(self, path: Path) -> None:
        try:
            info = path.lstat()
        except OSError as exc:
            self._error(f"{path}: {exc.strerror or exc}")
            return
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            self.files_skipped += 1
            return

        self.files_scanned += 1
        rel = path.relative_to(self.root).as_posix()
        ext = path.suffix.casefold()
        if self.options.max_file_bytes and info.st_size > self.options.max_file_bytes:
            self._progress(path)
            self.files_unhashed += 1
            view = FileView(rel, path.name, ext, "/" not in rel, b"", b"", "", "", "", info.st_size)
            self._apply_name_rules(rel, path.name, view, "filename")
            return

        keep = 4096
        if ext in self.content_exts or path.name.casefold() in SPECIAL_NAMES or ext in SPECIAL_EXTENSIONS:
            keep = max(keep, self.options.max_pattern_bytes)
        show_bytes = info.st_size >= 8 * 1024 * 1024
        self._progress(path, 0 if show_bytes else None, info.st_size if show_bytes else None)
        try:
            sha256, md5, size, data = _digest(
                path,
                keep,
                (lambda done: self._progress(path, done, info.st_size)) if show_bytes else None,
            )
        except OSError as exc:
            self._error(f"{rel}: {exc.strerror or exc}")
            return

        text = data.decode("utf-8", errors="ignore").replace("\x00", "")
        view = FileView(
            rel=rel,
            name=path.name,
            ext=ext,
            at_root="/" not in rel,
            header=data[:8],
            data=data,
            text=text,
            sha256=sha256,
            md5=md5,
            size=size,
        )
        self._hash_hit(view)
        self._eicar_hit(view)
        self._apply_name_rules(rel, path.name, view, "filename")
        disguised = header_hit(view)
        if disguised is not None:
            self._add(disguised)
        self._content_hits(view)
        for extra in refine(self.hits, view):
            self._add(extra)
        for extra in structural_hits(path, view):
            self._add(extra)
        self._archive_hits(path, view)

    def _hash_hit(self, view: FileView) -> None:
        record = self.signatures.by_sha256.get(view.sha256) or self.signatures.by_md5.get(view.md5)
        if record is None:
            return
        self._add(
            _make_hit(
                view,
                kind=record.kind,
                family=record.family,
                severity=record.severity,
                method="hash",
                rule=record.name,
                detail=record.description,
            )
        )

    def _eicar_hit(self, view: FileView) -> None:
        if any(hit.path == view.rel and hit.family == "EICAR" for hit in self.hits):
            return
        raw = marker().encode("ascii")
        if raw in view.data or raw in view.data.replace(b"\x00", b""):
            self._add(
                _make_hit(
                    view,
                    kind="test",
                    family="EICAR",
                    severity="info",
                    method="content",
                    rule="eicar-text",
                    detail="The file contains the standard antivirus test string. It is a test file, not malware.",
                )
            )

    def _apply_name_rules(self, display: str, filename: str, view: FileView, method: str) -> None:
        ext = ("." + filename.rsplit(".", 1)[1].casefold()) if "." in filename else ""
        for rule in self.filename_rules:
            if rule.regex is not None and rule.regex.search(filename):
                self._add(_rule_hit(view, display, rule, method))
        folded = filename.casefold()
        for rule in self.name_rules:
            if folded in rule.names:
                self._add(_rule_hit(view, display, rule, method))
        for rule in self.extension_rules:
            if ext in rule.extensions:
                self._add(_rule_hit(view, display, rule, method))

    def _content_hits(self, view: FileView) -> None:
        if not view.text:
            return
        for rule in self.content_rules:
            if rule.extensions and view.ext not in rule.extensions:
                continue
            if rule.regex is not None and rule.regex.search(view.text):
                self._add(_rule_hit(view, view.rel, rule, "content"))

    def _archive_hits(self, path: Path, view: FileView) -> None:
        if view.ext not in ARCHIVE_EXTENSIONS or view.size > ARCHIVE_LIMIT:
            return
        for inner in _zip_names(path):
            base = inner.replace("\\", "/").rstrip("/").split("/")[-1]
            if not base or base in {".", ".."}:
                continue
            display = f"{view.rel} -> {inner}"
            self._apply_name_rules(display, base, view, "archive")

    def _clamav(self) -> None:
        binary = shutil.which("clamscan")
        if binary is None:
            self.clamav = "unavailable"
            self._error("ClamAV was requested, but clamscan is not installed.")
            return
        try:
            proc = subprocess.run(
                [binary, "-r", "--infected", "--no-summary", str(self.root)],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            self.clamav = "failed"
            self._error(f"ClamAV failed: {exc}")
            return
        if proc.returncode not in {0, 1}:
            self.clamav = "failed"
            message = (proc.stderr or proc.stdout or "clamscan failed").strip().splitlines()
            self._error("ClamAV failed: " + (message[0] if message else "clamscan failed"))
            return
        self.clamav = "used"
        for line in (proc.stdout or "").splitlines():
            if not line.endswith(" FOUND"):
                continue
            body = line[: -len(" FOUND")]
            if ": " not in body:
                continue
            found, signature = body.rsplit(": ", 1)
            self._clam_hit(found, signature)

    def _clam_hit(self, found: str, signature: str) -> None:
        path = Path(found)
        try:
            rel = path.resolve().relative_to(self.root.resolve()).as_posix()
        except (OSError, ValueError):
            rel = found
        kind = _classify_clamav(signature)
        severity = {"test": "info", "pup": "low", "suspicious": "medium"}.get(kind, "critical")
        sha256 = md5 = ""
        size = 0
        if path.is_file() and not path.is_symlink():
            try:
                sha256, md5, size, _ = _digest(path, 0)
            except OSError:
                pass
        self._add(
            Hit(
                path=rel,
                kind=kind,
                family=signature,
                severity=severity,
                method="clamav",
                rule=signature,
                detail=f"ClamAV reports this file as {signature}.",
                sha256=sha256,
                md5=md5,
                size=size,
            )
        )

    def _add(self, hit: Hit) -> None:
        key = (hit.path, hit.family, hit.rule, hit.method)
        if key in self._seen:
            return
        self._seen.add(key)
        self.hits.append(hit)

    def _error(self, message: str) -> None:
        self.error_count += 1
        if len(self.errors) < 100:
            self.errors.append(message)

    def _progress(self, path: Path, done: int | None = None, total: int | None = None) -> None:
        if not self.options.progress:
            return
        if not sys.stderr.isatty():
            if done is None and self.files_scanned % 500 == 0:
                print(f"Scanning... {self.files_scanned} files", file=sys.stderr)
            return
        now = time.monotonic()
        name_changed = path.name != self._progress_name
        if not name_changed and now - self._last_progress < 0.2:
            return
        self._last_progress = now
        self._progress_name = path.name
        name = path.name if len(path.name) <= 32 else path.name[:29] + "..."
        extra = ""
        if done is not None and total:
            extra = f"  {format_size(done)} / {format_size(total)}"
        sys.stderr.write(f"\r\033[KScanning {self.files_scanned} files  {name}{extra}")
        sys.stderr.flush()

    def _end_progress(self) -> None:
        if self.options.progress and sys.stderr.isatty():
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()


def scan_path(root: Path, signatures: SignatureSet, options: ScanOptions | None = None) -> ScanResult:
    folder = root.expanduser().resolve()
    if not folder.is_dir():
        raise NotADirectoryError(folder)
    return Scanner(folder, signatures, options or ScanOptions()).run()


def _digest(path: Path, keep: int, on_progress=None) -> tuple[str, str, int, bytes]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    kept = bytearray()
    size = 0
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            sha256.update(chunk)
            md5.update(chunk)
            if len(kept) < keep:
                kept.extend(chunk[: keep - len(kept)])
            if on_progress is not None:
                on_progress(size)
    return sha256.hexdigest(), md5.hexdigest(), size, bytes(kept)


def _zip_names(path: Path, limit: int = 5000) -> list[str]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError:
        return []
    try:
        with os.fdopen(fd, "rb") as handle:
            try:
                with zipfile.ZipFile(handle) as archive:
                    names = []
                    for info in archive.infolist():
                        if len(names) >= limit:
                            break
                        if info.is_dir():
                            continue
                        names.append(info.filename)
                    return names
            except (zipfile.BadZipFile, OSError, ValueError):
                return []
    except OSError:
        return []


def _make_hit(view: FileView, *, kind: str, family: str, severity: str, method: str, rule: str, detail: str) -> Hit:
    return Hit(
        path=view.rel,
        kind=kind,
        family=family,
        severity=severity,
        method=method,
        rule=rule,
        detail=detail,
        sha256=view.sha256,
        md5=view.md5,
        size=view.size,
    )


def _rule_hit(view: FileView, display: str, rule, method: str) -> Hit:
    detail = rule.description
    if method == "archive":
        detail = "Inside the archive: " + detail[0].lower() + detail[1:]
        detail += " The hash below is the archive itself."
    return Hit(
        path=display,
        kind=rule.kind,
        family=rule.family,
        severity=rule.severity,
        method=method,
        rule=rule.id,
        detail=detail,
        sha256=view.sha256,
        md5=view.md5,
        size=view.size,
    )


def _classify_clamav(signature: str) -> str:
    tokens = re.split(r"[.\-_ ]+", signature.casefold())
    checks = (
        ("eicar", "test"),
        ("ransom", "ransomware"),
        ("worm", "worm"),
        ("backdoor", "backdoor"),
        ("stealer", "infostealer"),
        ("keylog", "infostealer"),
        ("spyware", "infostealer"),
        ("dropper", "dropper"),
        ("downloader", "dropper"),
        ("adware", "pup"),
        ("pua", "pup"),
        ("pup", "pup"),
        ("trojan", "trojan"),
        ("virus", "virus"),
    )
    for needle, kind in checks:
        if any(needle in token for token in tokens):
            return kind
    return "suspicious"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
