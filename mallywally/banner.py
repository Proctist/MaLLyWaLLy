"""Startup banner: a skull with a USB mark."""

from __future__ import annotations

import os
import sys

from . import TOOL_NAME, __version__

AUTHOR = "PROCTIST"

# Drawn to match the startup logo: a mark on the left, a dead
# face in the middle, and a USB-style block on the right.
# Block letters for the tool name, same style as a figlet "big" banner.
_NAME = (
    r" __  __       _      _        __          __   _      _",
    r"|  \/  |     | |    | |       \ \        / /  | |    | |",
    r"| \  / | __ _| |    | |    _   \ \  /\  / /_ _| |    | |    _   _",
    r"| |\/| |/ _` | |    | |   | | | \ \/  \/ / _` | |    | |   | | | |",
    r"| |  | | (_| | |____| |___| |_| |\  /\  / (_| | |____| |___| |_| |",
    r"|_|  |_|\__,_|______|______\__, | \/  \/ \__,_|______|______\__, |",
    r"                            __/ |                            __/ |",
    r"                           |___/                            |___/",
)

_LOGO = (
    "                /*###@----------\\",
    "        **#*  / \\       _----_      /####\\  \\_______|",
    "          *#  | | |    |      |      \\/     |   Z   |",
    "          #@  \\/ |     \\  X  /        /     |       |",
    "        *#@   -\\ /      \\____/     |####|   | (X)   |",
    "        **|/ / / | |####| |####| |____|     |-------|",
    "                \\ |####|   ___| |/",
)


def print_banner(hash_count: int, indicator_count: int) -> None:
    hashes = f"{hash_count} hash signature" if hash_count == 1 else f"{hash_count} hash signatures"
    rules = f"{indicator_count} indicator rule" if indicator_count == 1 else f"{indicator_count} indicator rules"
    green = "38;2;80;255;140"
    red = "38;2;255;40;55"
    neon = "38;2;57;255;20"
    neon_red = "38;2;255;20;70"
    white = "1;97"
    lines = [("", red), ("", red)]
    lines.extend((line, red) for line in _LOGO)
    lines.append(("", green))
    lines.extend((line, neon) for line in _NAME)
    lines.append(("", green))
    info = (
        (_version_label(), True, green),
        ("USB malware signature scanner", False, green),
        (f"{hashes}  -  {rules}", False, green),
    )
    lines.extend((_bracket(text, first), color) for text, first, color in info)
    credit = _bracket(f"Made by {AUTHOR}", False)
    start = credit.index(AUTHOR)
    lines.append((
        credit,
        None,
        [
            (credit[:start], white),
            (AUTHOR, neon_red),
            (credit[start + len(AUTHOR):], white),
        ],
    ))
    _print_block(lines)


def _version_label() -> str:
    return f"v{__version__}"


def _bracket(text: str, first: bool, width: int = 54) -> str:
    prefix = "       =[ " if first else "+ -- --=[ "
    gap = width - len(text)
    if gap < 1:
        gap = 1
    return f"{prefix}{text}{' ' * gap}]"


def _print_block(lines: list) -> None:
    width = max(len(item[0]) for item in lines)
    colored = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    for item in lines:
        text = item[0]
        pad = width - len(text)
        if len(item) == 3:
            segments = list(item[2])
            if pad:
                segments.append((" " * pad, segments[-1][1]))
            if colored:
                print("".join(f"\033[{color}m{part}" for part, color in segments) + "\033[0m")
            else:
                print(text.ljust(width))
            continue
        padded = text.ljust(width)
        color = item[1]
        if colored:
            print(f"\033[{color}m{padded}\033[0m")
        else:
            print(padded)
    print()
