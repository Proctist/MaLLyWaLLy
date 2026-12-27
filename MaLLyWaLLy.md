# MaLLyWaLLy

MaLLyWaLLy is a Python scanner for USB drives. Plug in a drive and it reads the files, compares them with malware signatures, and reports the kind of malware it finds.

It only reads. It does not open programs from the drive, and it does not delete anything. When it has to mount a drive itself, it mounts it read-only.

## What a scan tells you

Each match has three labels:

- **Kind** is the category: worm, trojan, ransomware, dropper, infostealer, backdoor, virus, pup, suspicious, or test.
- **Family** is the more specific name, such as `USB-autorun`, `Double-extension`, or a ClamAV signature name.
- **Method** is how it was found: hash, filename, content, header, layout, archive, or clamav.

One file can match more than one rule. The report lists every match, with the most severe first.

| Kind | What MaLLyWaLLy means by it |
| --- | --- |
| worm | Built to spread through removable drives |
| trojan | A program pretending to be a document, picture, or other harmless file |
| ransomware | Behavior tied to locking files and removing backups |
| dropper | A shortcut or script whose job is to launch another program |
| infostealer | A lure associated with stealing data, such as a network shortcut |
| backdoor | A remote-access family, usually from a hash or from ClamAV |
| virus | A virus family, usually from a hash or from ClamAV |
| pup | A potentially unwanted program reported by ClamAV |
| suspicious | A weak signal, such as a program sitting in the root of the drive |
| test | The EICAR antivirus test file, which is a test string, not malware |

Severity runs from `info` (the test file) through `low`, `medium`, `high`, and `critical`.

## How a scan works

1. MaLLyWaLLy asks Linux which block devices are USB drives. It uses `lsblk`. If that fails, it reads `/sys/block` and `/proc/mounts`.
2. If the drive has no mount point, it tries `udisksctl mount` with read-only options (`ro,noexec,nodev,nosuid`).
3. It walks every regular file on that filesystem. Symbolic links are skipped, so a link cannot pull the scan off the drive and onto the computer.
4. It hashes each file with SHA-256 and MD5 while it reads. Nothing on the drive is executed.
5. It checks the hash database, the file name, the first bytes of the file, and text in scripts and shortcuts.
6. For zip-based files (`.zip`, `.jar`, `.docx`, `.xlsx`, `.pptx`, and OpenDocument files) it reads the names inside the archive. It does not unpack them. Those inner-name checks stop at 5,000 entries and skip archives larger than 50 MB.
7. If you pass `--clamav` and `clamscan` is installed, ClamAV scans the same folder. MaLLyWaLLy turns ClamAV's signature name into a kind.
8. It prints the matches. With `--json`, it also writes the same result to a file.
9. In watch mode, when the drive disappears it prints `USB removed` and waits for the next one.

```text
USB plugged in
      |
      v
find the device ---- not mounted ---- mount read-only
      |
      v
walk files (no symlinks, no execution)
      |
      +-- SHA-256 / MD5  ----> hash database
      +-- file name      ----> indicator rules
      +-- file header    ----> disguised program?
      +-- script text    ----> behavior rules
      +-- archive names  ----> hidden file names
      +-- clamscan       ----> optional
      |
      v
report: kind, family, file, hashes
```

## How the kind is chosen

The kind comes from the rule that matched, not from a guess after the fact.

- A hash in `signatures/hashes.json` carries its own kind and family. The included hash is the EICAR test file. Add more hashes for real families you want to name.
- A file name like `invoice.pdf.exe` is a **trojan** (`Double-extension`).
- `autorun.inf` is a **worm**. If it contains an `open=` or `shellexecute=` line, the severity rises to critical and the report shows the program it launches.
- A file whose name looks like a document or picture, but whose header is a Windows (`MZ`) or Linux (`ELF`) program, is a **trojan** (`Disguised-PE` or `Disguised-ELF`).
- Script text that deletes shadow copies, disables boot recovery, or deletes the backup catalog is **ransomware**.
- A `.lnk` or `.url` shortcut that launches PowerShell, `cmd.exe`, `mshta`, `wscript`, `cscript`, `rundll32`, or `regsvr32` is a **dropper**.
- A `.desktop` file that runs `bash -c`, `sh -c`, `python -c`, `curl`, or `wget` is a **dropper**.
- A Shell Command File (`.scf`) is an **infostealer** lure. A network path in that file raises it to high.
- A `desktop.ini` whose folder icon points at a program is a **worm** (`Icon-spoof`).
- A program inside a `recycler` or `recycled` folder is a **worm** (`Recycler-drop`).
- A program in the root of the drive, with no stronger rule, is **suspicious**.
- ClamAV names are mapped from words in the signature: `Ransom` becomes ransomware, `Trojan` becomes trojan, `Worm` becomes worm, and so on. The family line keeps ClamAV's full signature name.

## Checks that always run

These are built into the program, on top of the rules in `signatures/indicators.json`. ClamAV is optional. The structural checks below run with no ClamAV database:

| Check | Kind | Severity |
| --- | --- | --- |
| SHA-256 or MD5 is in the hash database | from the signature | from the signature |
| EICAR test string | test | info |
| Double extension, such as `.pdf.exe` | trojan | high |
| `autorun.inf` | worm | high, or critical if it launches a program |
| Document extension with a program header | trojan or dropper | high |
| Ransomware command text in a script or text file | ransomware | high or critical |
| Encoded PowerShell launch | dropper | high |
| Windows Run-key path in a script | trojan | high |
| Shortcut that launches a script host | dropper | high |
| `.scf` file, especially with a network path | infostealer | medium or high |
| Folder icon pointing at a program | worm | high |
| Program inside `recycler` or `recycled` | worm | medium |
| Program in the drive root | suspicious | low |
| Suspicious name inside a zip-based archive | from the name rule | from the name rule |
| Linux `.desktop` launcher with a shell one-liner | dropper | high |
| Packed Windows program, or a section that is writable and executable | trojan | high |
| Office file that contains a VBA project | dropper | high |
| PDF with JavaScript, an open action, or an embedded file | dropper | high |
| RTF with an embedded object marker | trojan | high |
| Script whose encoded text decodes to a program | dropper | high |

The hash database ships with one record: the 68-byte EICAR test file.

```text
SHA-256  275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
MD5      44d88612fea8a8f36de82e1278abb02f
```

## How to run it

Python 3.9 or newer. No extra packages.

From this project folder:

```bash
python3 mallywally.py
```

Startup prints the green logo, the name MaLLyWaLLy in block letters, the version, the signature counts, and `Made by PROCTIST`. `--quiet` skips that banner.

If a USB drive is already plugged in, that scans it. If nothing is plugged in, MaLLyWaLLy waits until one is connected. Press Ctrl+C to stop.

```bash
python3 mallywally.py watch
python3 mallywally.py list
python3 mallywally.py scan
python3 mallywally.py scan /media/$USER/USBNAME
python3 mallywally.py --kind worm --kind trojan
python3 mallywally.py signatures
python3 mallywally.py import-hashes hashes.csv
python3 mallywally.py self-test
python3 mallywally.py --help
python3 mallywally.py --version
```

`self-test` builds harmless fixtures in a temporary folder, scans them, and prints a full report. It does not need a USB drive. A passing run ends with `Self-test passed.`

Commands:

| Command | What it does |
| --- | --- |
| *(none)* | Scan a USB that is already plugged in. If none is connected, wait until one is. |
| `watch` | Keep running and scan each USB when it is connected. |
| `scan` | Scan every connected USB. |
| `scan FOLDER` | Scan that folder, even when it is not a USB mount. A folder path by itself does the same thing: `python3 mallywally.py /media/$USER/USBNAME`. |
| `list` | Show USB drives the system can see. |
| `signatures` | Show the loaded hash signatures and indicator rules. |
| `import-hashes FILE` | Add SHA-256 or MD5 rows from a CSV or text file. |
| `self-test` | Build harmless fixtures and check that detection works. |
| `help` | Print the same text as `--help`. |

Every parameter:

| Parameter | Default | What it does |
| --- | --- | --- |
| `--help` | | Print the command list and stop. |
| `--version` | | Print `MaLLyWaLLy` and the version, then stop. |
| `--clamav` | off | Also run `clamscan` on the same folder. The built-in rules still run. |
| `--kind KIND` | all kinds | Show only this kind. Repeat it, or separate names with commas: `--kind worm,trojan`. |
| `--json FILE` | | Write the report as JSON. In watch mode, each scan gets a timestamp in the file name. |
| `--no-mount` | mount | Do not try to mount an unmounted drive. |
| `--quiet` | off | Skip the startup banner and the Scan summary. Findings still print. |
| `--signatures DIR` | `signatures/` | Use another folder of hash and indicator JSON files. |
| `--interval SECONDS` | `2` | How often watch mode checks for a new USB. The smallest value used is `0.5`. |
| `--max-pattern-bytes N` | `2000000` | How many bytes of a script or shortcut are read for text rules. Minimum `1024`. |
| `--max-file-mb N` | `0` | Skip hashing files larger than this many megabytes. `0` means hash every file. |

These can be combined. This scans with ClamAV, writes a JSON report, and prints only worms and trojans:

```bash
python3 mallywally.py --clamav --json report.json --kind worm --kind trojan --max-file-mb 200 scan
```

Watch for new drives, use ClamAV, and save each scan under its own file:

```bash
python3 mallywally.py --clamav --json reports/scan.json --interval 2 watch
```

Exit codes from a scan:

| Code | Meaning |
| --- | --- |
| 0 | The scan finished and nothing matched |
| 1 | At least one signature matched |
| 2 | The folder, signature database, or mount was missing, or a parameter was invalid, such as an unknown `--kind` |
| 130 | Stopped with Ctrl+C |

## Adding your own signatures

Put extra JSON files in `signatures/custom/`, or import a list:

```bash
python3 mallywally.py import-hashes hashes.csv
```

CSV columns:

```text
sha256,name,kind,family,severity,description
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f,EICAR-Test-File,test,EICAR,info,Antivirus test file
```

A text file with one SHA-256 or MD5 per line also works. Lines starting with `#` are ignored. Imported rows are saved to `signatures/custom/imported.json` and picked up on the next scan.

Allowed kinds: `test`, `worm`, `trojan`, `virus`, `ransomware`, `dropper`, `infostealer`, `backdoor`, `pup`, `suspicious`.

Allowed severities: `info`, `low`, `medium`, `high`, `critical`.

A custom hash file looks like `signatures/hashes.json`: an object with a `hashes` list, or a bare list of those objects.

## ClamAV

The built-in database names the EICAR test file and the patterns above. ClamAV is the optional full database, and it is what supplies most real family names.

```bash
sudo apt install clamav clamav-freshclam
sudo freshclam
python3 mallywally.py --clamav
```

`--clamav` is a switch, not a command. Put it before the command, and add any other parameters you want:

```bash
python3 mallywally.py --clamav scan /media/$USER/USBNAME
python3 mallywally.py --clamav --kind ransomware watch
python3 mallywally.py --clamav --json report.json --quiet scan
```

The Scan block then shows `ClamAV used`. Each ClamAV match is a finding whose family is the ClamAV signature name. The kind is taken from words in that name, such as worm, trojan, or ransomware.

If `clamscan` is missing or its database is not ready, MaLLyWaLLy keeps going with the built-in signatures. The report says `ClamAV unavailable` or `ClamAV failed`. Leaving `--clamav` off is the normal way to scan with only the built-in rules, and the report says `ClamAV off`.

## Reading the report

This is a shortened report from `python3 mallywally.py self-test`. The files are harmless fixtures, created only to prove the rules fire.

```text
Scan
────────────
  Device      self-test                   Files       18
  Label       fixtures                    Findings    15
  Mount       /tmp/mallywally-...

Findings  (12 files, 15 matches)
────────────
  CRITICAL  (1)
   1. autorun.inf
      Size        25 B
      SHA-256     11f3c5a59eea9be30d6c79e7642bfcb45cdd48a2185e05921e76c989c1b66cb2
      CRITICAL worm         USB-autorun
      filename · autorun-inf
      The autorun file launches setup.exe.

docs/report.pdf
  HIGH      trojan        Disguised-PE
            header · header-pe
            The file has .pdf, and its header is a Windows program.

eicar.com
  INFO      test          EICAR
            hash · EICAR-Test-File
            Standard antivirus test file. It is a test string, not malware.

By kind
────────────
  trojan  (2)
    docs/report.pdf
    invoice.pdf.exe
  worm  (1)
    autorun.inf

Review these files before opening them.
```

On a real drive the `Device` line is the partition, such as `/dev/sdb1`, and `Mount` is the folder Linux attached it to.

A scan with no matches prints:

```text
No signatures matched.
The loaded signatures and heuristics did not match.
Unknown malware can still be on the drive.
```

The JSON report has the same findings plus timestamps, under a `scans` list.

## Limits

- A match means a known hash or a built-in pattern hit. A file with a new hash and none of these patterns is not named.
- Zero findings means these checks did not match. Unknown malware can still be on the drive.
- Files inside archives are not unpacked. Only names inside zip-based archives are checked, and only for archives up to 50 MB.
- Text rules read at most `--max-pattern-bytes` (default 2 MB) from scripts and shortcuts.
- Text rules can match a note that merely quotes the same commands.
- A normal program in a subfolder is not flagged on its own. A program in the root is only `suspicious` unless a stronger rule matches.
- USB detection and automatic mounting work on Linux. `scan FOLDER` can check any folder, including a copy of a drive that is already mounted.

## Files

| Path | Role |
| --- | --- |
| `mallywally.py` | Starts the program |
| `mallywally/cli.py` | Commands, watch loop, mounting |
| `mallywally/detect.py` | Finds USB devices |
| `mallywally/engine.py` | Walks files and matches signatures |
| `mallywally/parse.py` | Autorun, shortcuts, disguised programs, drive layout |
| `mallywally/signatures.py` | Loads JSON signatures and imports hash lists |
| `mallywally/report.py` | Prints the report and writes JSON |
| `mallywally/selftest.py` | Builds fixtures and checks the results |
| `signatures/hashes.json` | Hash database |
| `signatures/indicators.json` | Filename and content rules |
| `signatures/custom/` | Created when you import more hashes |
