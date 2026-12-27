"""Build harmless fixtures and check that MaLLyWaLLy reports them."""

from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path

from .eicar import payload
from .engine import scan_path
from .models import ScanOptions, ScanResult, SignatureSet
from .report import render
from .signatures import default_directory, import_hashes, load_signatures


CONTENT_SAMPLES = {
    "shadow-deletion": "vssadmin delete shadows /all /quiet",
    "recovery-disable": "bcdedit /set recoveryenabled no",
    "backup-catalog-deletion": "wbadmin delete catalog -quiet",
    "encoded-powershell": "powershell -encodedcommand ZQ==",
    "run-key-persistence": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "certutil-abuse": "certutil -decode blob.txt out.bin",
    "bitsadmin-transfer": "bitsadmin /transfer job http://example/a",
    "webclient-download": "New-Object Net.WebClient",
    "invoke-expression": "Invoke-Expression ($x)",
    "mshta-remote": "mshta http://example/a",
    "regsvr32-scriptlet": "regsvr32 /s scrobj.dll",
    "defender-tamper": "Add-MpPreference -ExclusionPath C:\\temp",
    "event-log-clear": "wevtutil cl Security",
    "usn-journal-delete": "fsutil usn deletejournal",
    "scheduled-task": "schtasks /create /tn demo",
    "startup-folder": "Start Menu\\Programs\\Startup",
    "hidden-attrib": "attrib +h +s secret",
    "wmic-create": "wmic process call create",
    "firewall-disable": "netsh advfirewall set allprofiles state off",
    "cipher-wipe": "cipher /w:C",
    "powershell-hidden": "powershell -windowstyle hidden",
    "ftp-script": "ftp -s:script.txt",
    "rundll32-url": "rundll32 shell32.dll http://example",
    "amsi-tamper": "amsiInitFailed",
    "office-autoopen": "Sub AutoOpen",
}


def run_self_test(signature_dir: Path | None = None) -> int:
    folder = signature_dir or default_directory()
    signatures = load_signatures(folder)
    for warning in signatures.warnings:
        print(f"warning: {warning}")

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mallywally-") as tmp:
        root = Path(tmp)
        created = _build_fixtures(root)
        result = scan_path(
            root,
            signatures,
            ScanOptions(device="self-test", label="fixtures", progress=False, use_clamav=False),
        )
        render(result)
        failures.extend(_evaluate(result, signatures, created))
    failures.extend(_check_import())

    print()
    if failures:
        print("Self-test failed.")
        for item in failures:
            print(f"  {item}")
        return 1
    print("Self-test passed.")
    return 0


def _build_fixtures(root: Path) -> int:
    written: list[str] = []

    def add(rel: str, data: str | bytes) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_bytes(data)
        written.append(rel)

    body = payload()
    add("eicar.com", body)
    add("eicar-note.txt", body + b"\n")
    add("invoice.pdf.exe", b"MZ" + b"\x90" * 32)
    add("setup.exe", b"MZ" + b"\x00" * 16)
    add("autorun.inf", "[autorun]\nopen=setup.exe\n")
    add("readme.txt", "Field notes from the lab.\n")
    add("click.pdf.lnk", b"powershell.exe\n")
    add("lure.scf", "[Shell]\nCommand=2\nIconFile=\\\\evil\\share\\icon.ico\n")
    add(
        "editor.desktop",
        "[Desktop Entry]\nType=Application\nName=Editor\nExec=gedit %F\n",
    )
    add(
        "run.desktop",
        "[Desktop Entry]\nType=Application\nName=Run\nExec=bash -c 'echo hi'\n",
    )
    add("docs/report.pdf", b"MZ" + b"\x00" * 64)
    add("scripts/go.bat", "@echo off\nvssadmin delete shadows /all /quiet\n")
    add("scripts/persist.bat", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n")
    add("apps/tool.exe", b"MZ" + b"\x00" * 16)
    add("music/desktop.ini", "[.ShellClassInfo]\nIconResource=evil.dll,0\n")
    add("recycler/run.exe", b"MZ" + b"\x00" * 8)
    add("packed/stub.exe", _packed_stub())
    add("docs/form.pdf", b"%PDF-1.4\n1 0 obj << /JavaScript 2 0 R >> endobj\n")
    add("scripts/encoded.ps1", _encoded_program())
    add("docs/invoice.docm", _macro_document())

    import zipfile

    photos = root / "packed" / "photos.zip"
    notes = root / "packed" / "notes.zip"
    photos.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(photos, "w") as archive:
        archive.writestr("payload/invoice.pdf.exe", b"not a real program")
    with zipfile.ZipFile(notes, "w") as archive:
        archive.writestr("readme.txt", b"hello")
    written.extend(["packed/photos.zip", "packed/notes.zip"])

    try:
        (root / "outside-link").symlink_to("/etc/passwd")
        (root / "outside-dir").symlink_to("/")
    except OSError:
        pass
    return len(written)


def _evaluate(result: ScanResult, signatures: SignatureSet, created: int) -> list[str]:
    failures: list[str] = []
    digest = hashlib.sha256(payload()).hexdigest()
    md5 = hashlib.md5(payload()).hexdigest()
    record = signatures.by_sha256.get(digest)
    if record is None or record.family != "EICAR":
        failures.append(f"EICAR SHA-256 {digest} is not loaded as family EICAR")
    elif record.md5 and record.md5 != md5:
        failures.append("EICAR MD5 in the database does not match the test file")

    if len(payload()) != 68:
        failures.append(f"EICAR payload is {len(payload())} bytes, expected 68")

    if result.files_scanned != created:
        failures.append(f"scanned {result.files_scanned} files, expected {created}")
    if result.files_scanned > created + 5:
        failures.append("the scanner followed a link outside the fixture folder")

    expectations = [
        ("eicar.com", "EICAR", "info", "hash"),
        ("eicar-note.txt", "EICAR", "info", "content"),
        ("invoice.pdf.exe", "Double-extension", "high", "filename"),
        ("docs/report.pdf", "Disguised-PE", "high", "header"),
        ("autorun.inf", "USB-autorun", "critical", None),
        ("scripts/go.bat", "Ransomware-behavior", "critical", "content"),
        ("scripts/persist.bat", "Registry-run-key", "high", "content"),
        ("click.pdf.lnk", "Shortcut-launcher", "high", "layout"),
        ("lure.scf", "SCF-lure", "high", None),
        ("music/desktop.ini", "Icon-spoof", "high", "layout"),
        ("setup.exe", "Root-program", "low", "layout"),
        ("recycler/run.exe", "Recycler-drop", "medium", "layout"),
        ("run.desktop", "Desktop-launcher", "high", "layout"),
        ("packed/photos.zip -> payload/invoice.pdf.exe", "Double-extension", "high", "archive"),
        ("packed/stub.exe", "Packed-PE", "high", "structure"),
        ("docs/form.pdf", "PDF-active", "high", "structure"),
        ("scripts/encoded.ps1", "Hidden-payload", "high", "structure"),
        ("docs/invoice.docm", "Office-macro", "high", "structure"),
    ]
    for path, family, severity, method in expectations:
        failures.extend(_expect(result, path, family, severity, method))

    autorun = _find(result, "autorun.inf", "USB-autorun")
    if autorun is not None and "setup.exe" not in autorun.detail:
        failures.append("autorun detail does not name setup.exe")

    forbidden = {"readme.txt", "apps/tool.exe", "packed/notes.zip", "editor.desktop"}
    for hit in result.hits:
        for path in forbidden:
            if hit.path == path or hit.path.startswith(path + " ->"):
                failures.append(f"{path} was flagged as {hit.family}")

    content_ids = {rule.id for rule in signatures.indicators if rule.where == "content"}
    missing = content_ids - set(CONTENT_SAMPLES)
    if missing:
        failures.append("content rules without samples: " + ", ".join(sorted(missing)))
    for rule in signatures.indicators:
        sample = CONTENT_SAMPLES.get(rule.id)
        if sample is None or rule.regex is None:
            continue
        if not rule.regex.search(sample):
            failures.append(f"rule {rule.id} did not match its sample")

    double = next((rule for rule in signatures.indicators if rule.id == "double-extension"), None)
    if double is None or double.regex is None:
        failures.append("double-extension rule is missing")
    elif not double.regex.search("invoice.pdf.exe") or double.regex.search("setup.exe"):
        failures.append("double-extension rule matched the wrong names")

    rtl = next((rule for rule in signatures.indicators if rule.id == "rtl-override"), None)
    if rtl is None or rtl.regex is None or not rtl.regex.search("photo\u202etxt.exe"):
        failures.append("rtl-override rule did not match a disguised name")
    lure = next((rule for rule in signatures.indicators if rule.id == "payment-lure"), None)
    if lure is None or lure.regex is None:
        failures.append("payment-lure rule is missing")
    elif not lure.regex.search("invoice.exe") or lure.regex.search("setup.exe"):
        failures.append("payment-lure rule matched the wrong names")

    if failures:
        print()
        print("Findings during the failed self-test:")
        for hit in result.hits:
            print(f"  {hit.severity} {hit.kind} {hit.family} {hit.method} {hit.rule} {hit.path}")
    return failures


def _expect(result: ScanResult, path: str, family: str, severity: str | None, method: str | None) -> list[str]:
    hit = _find(result, path, family)
    if hit is None:
        return [f"missing {family} on {path}"]
    problems = []
    if severity and hit.severity != severity:
        problems.append(f"{path} {family} severity is {hit.severity}, expected {severity}")
    if method and hit.method != method:
        problems.append(f"{path} {family} method is {hit.method}, expected {method}")
    return problems


def _find(result: ScanResult, path: str, family: str):
    for hit in result.hits:
        if hit.path == path and hit.family == family:
            return hit
    return None


def _packed_stub() -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = (0x80).to_bytes(4, "little")
    coff = bytearray(20)
    coff[0:2] = (0x14C).to_bytes(2, "little")
    coff[2:4] = (1).to_bytes(2, "little")
    section = bytearray(40)
    section[0:8] = b"UPX0\0\0\0\0"
    section[16:20] = (0x200).to_bytes(4, "little")
    section[20:24] = (0x200).to_bytes(4, "little")
    section[36:40] = (0x20000020 | 0x80000000 | 0x40000000).to_bytes(4, "little")
    blob = bytes(dos) + b"PE\0\0" + bytes(coff) + bytes(section)
    blob += b"\0" * (0x200 - len(blob))
    blob += bytes(range(256)) * 2
    return blob


def _encoded_program() -> str:
    import base64

    return base64.b64encode(b"MZ" + b"\x00" * 80).decode("ascii") + "\n"


def _macro_document() -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/vbaProject.bin", b"macro")
        archive.writestr("[Content_Types].xml", "<Types></Types>")
    return buffer.getvalue()


def _check_import() -> list[str]:
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="mallywally-import-") as tmp:
        root = Path(tmp)
        digest = "ab" * 32
        csv_file = root / "list.csv"
        csv_file.write_text(
            "sha256,name,kind,family,severity,description\n"
            f"{digest},Sample,trojan,SampleFamily,high,example row\n"
            "not-a-hash,Bad,trojan,X,high,nope\n",
            encoding="utf-8",
        )
        new_count, _updated, skipped, _dest = import_hashes(csv_file, root / "db")
        if new_count != 1 or skipped < 1:
            failures.append(f"import stored {new_count} and skipped {skipped}")
            return failures
        loaded = load_signatures(root / "db")
        record = loaded.by_sha256.get(digest)
        if record is None or record.family != "SampleFamily":
            failures.append("imported hash did not load")
    return failures
