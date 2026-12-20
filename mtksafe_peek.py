#!/usr/bin/env python3
"""mtksafe peek - a read-only MediaTek partition table inspector.

Parses a raw GPT image (as saved by `mtk.py gpt <dir>`) or the text table
printed by `mtk.py printgpt`, and shows each partition with its size and a
conservative risk tier:

    identity  unique per-device data (IMEI, calibration, keys) - back up!
    brick     early boot chain - a bad write can stop the phone booting
    firmware  reflashable system image
    user      user data
    unknown   unrecognised - treat as dangerous until proven otherwise

It never touches a device. Zero dependencies, Python 3.10+.

    python3 mtksafe_peek.py gpt.bin
    python3 mtksafe_peek.py gpt.txt --json
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

GPT_SIGNATURE = b"EFI PART"
HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
ENTRY = struct.Struct("<16s16sQQQ72s")

IDENTITY_PREFIXES = (
    "nvram", "nvdata", "nvcfg", "protect", "persist", "proinfo", "md1img",
    "modem", "md_udc", "keystore", "frp", "seccfg",
)
IDENTITY_EXACT = frozenset({"efuse", "otp", "decrypt"})
BRICK_PREFIXES = ("preloader", "lk", "tee", "gz", "spmfw")
BRICK_EXACT = frozenset({"lk2", "boot_para"})
FIRMWARE_EXACT = frozenset({
    "boot", "recovery", "vbmeta", "vbmeta_system", "vbmeta_vendor", "dtbo",
    "super", "system", "vendor", "product", "system_ext", "odm",
    "vendor_boot", "init_boot", "boot_a", "boot_b", "recovery_a",
    "recovery_b", "vbmeta_a", "vbmeta_b", "dtbo_a", "dtbo_b", "expdb",
    "para", "cust", "oppo_custom", "my_product",
})
FIRMWARE_PREFIXES = ("scp", "sspm")
USER_EXACT = frozenset(
    {"userdata", "metadata", "cache", "sdcard", "internal_sd", "data"}
)

NOTES = {
    "identity": "unique per-device data - a wrong write may be unrecoverable",
    "brick": "early boot chain - a bad write can stop the phone booting",
    "firmware": "reflashable system image",
    "user": "user data",
    "unknown": "unrecognised - treated as dangerous until proven otherwise",
}


@dataclass(frozen=True)
class Partition:
    name: str
    size: int | None = None
    offset: int | None = None
    tier: str = "unknown"

    def to_dict(self) -> dict:
        return asdict(self)


def tier_of(name: str) -> str:
    base = name.lower()
    if len(base) > 2 and base[-2] == "_" and base[-1] in "ab":
        base = base[:-2]
    if base in USER_EXACT:
        return "user"
    if base in IDENTITY_EXACT or base.startswith(IDENTITY_PREFIXES):
        return "identity"
    if base in BRICK_EXACT or base.startswith(BRICK_PREFIXES):
        return "brick"
    if base in FIRMWARE_EXACT or base.startswith(FIRMWARE_PREFIXES):
        return "firmware"
    return "unknown"


def parse_gpt_binary(data: bytes, sector_size: int = 512) -> list[Partition]:
    if len(data) < sector_size * 2:
        raise ValueError("file too small to contain a GPT header")
    fields = HEADER.unpack_from(data, sector_size)
    if fields[0] != GPT_SIGNATURE:
        raise ValueError("not a GPT image: missing 'EFI PART' at LBA 1")
    entries_lba, num_entries, entry_size = fields[10], fields[11], fields[12]
    if entry_size < ENTRY.size or num_entries == 0 or num_entries > 1024:
        raise ValueError("implausible GPT geometry")
    start = entries_lba * sector_size
    if start + num_entries * entry_size > len(data):
        raise ValueError("GPT entry array outside the file")
    parts: list[Partition] = []
    for i in range(num_entries):
        type_guid, _uniq, first, last, _attrs, raw_name = ENTRY.unpack_from(
            data, start + i * entry_size
        )
        if type_guid == b"\x00" * 16 or first > last:
            continue
        name = raw_name.decode("utf-16-le", "replace").split("\x00")[0]
        parts.append(
            Partition(
                name=name or f"entry{i}",
                size=(last - first + 1) * sector_size,
                offset=first * sector_size,
                tier=tier_of(name),
            )
        )
    if not parts:
        raise ValueError("GPT has no non-empty entries")
    return parts


PATTERNS = (
    re.compile(
        r"^\s*(?P<name>[A-Za-z0-9_.\-]+)\s*:?\s*(?:Offset:\s*)?"
        r"0x(?P<off>[0-9a-fA-F]+)\s*[,; ]\s*(?:Length:\s*)?"
        r"0x(?P<len>[0-9a-fA-F]+)"
    ),
    re.compile(
        r"^\s*(?P<name>[A-Za-z0-9_.\-]+)[,\s]+"
        r"(?P<off>0x[0-9a-fA-F]+)[,\s]+(?P<len>0x[0-9a-fA-F]+)"
    ),
)


def parse_printgpt(text: str) -> list[Partition]:
    parts: list[Partition] = []
    seen: set[str] = set()
    for line in text.splitlines():
        for pattern in PATTERNS:
            match = pattern.match(line)
            if not match:
                continue
            name = match.group("name")
            if name in seen:
                break
            length = int(match.group("len"), 16)
            if length <= 0:
                break
            seen.add(name)
            parts.append(
                Partition(
                    name=name,
                    size=length,
                    offset=int(match.group("off"), 16),
                    tier=tier_of(name),
                )
            )
            break
    if not parts:
        raise ValueError("no partition lines found (printgpt text expected)")
    return parts


def load(path: Path, sector_size: int) -> list[Partition]:
    raw = path.read_bytes()
    if len(raw) > 512 and raw[512:520] == GPT_SIGNATURE:
        return parse_gpt_binary(raw, sector_size)
    try:
        return parse_printgpt(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ValueError("input is neither a GPT image nor UTF-8 text") from exc


def human(size: int | None) -> str:
    if size is None:
        return "?"
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mtksafe peek",
        description="Read-only MediaTek partition table inspector.",
    )
    parser.add_argument("file", type=Path)
    parser.add_argument("--sector-size", type=int, default=512)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        parts = load(args.file, args.sector_size)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps([p.to_dict() for p in parts], indent=2))
        return 0
    print(f"{'#':>3}  {'name':<22} {'size':>10}  {'offset':>10}  tier")
    print("-" * 66)
    for i, part in enumerate(parts, 1):
        offset = f"0x{part.offset:x}" if part.offset is not None else "?"
        print(
            f"{i:>3}  {part.name:<22} {human(part.size):>10}  "
            f"{offset:>10}  {part.tier}"
        )
    print()
    for tier in ("identity", "brick", "unknown"):
        names = [p.name for p in parts if p.tier == tier]
        if names:
            print(f"{tier:>8}: {', '.join(names)}")
            print(f"          {NOTES[tier]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
