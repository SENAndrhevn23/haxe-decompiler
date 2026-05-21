#!/usr/bin/env python3
"""
Psych Engine / Haxe EXE string & signature extractor

This does not magically recover the original Haxe source.
It helps you extract useful text from a compiled EXE:
- PE section info
- printable strings with offsets
- Haxe/OpenFL/Lime/Flixel-related strings
- likely class / file path hints
- JSON + text outputs for later analysis

Usage:
  python decompiler.py
  python decompiler.py PsychEngine.exe

Optional dependency:
  pip install pefile
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Tuple


KEYWORDS = [
    "haxe",
    "hxcpp",
    "openfl",
    "lime",
    "flixel",
    "flx",
    "Main.main",
    "__hxcpp",
    "__boot",
    "FlxState",
    "FlxG",
    "FlxSprite",
    "openfl.display",
    "lime.app",
    "lime.graphics",
    "lime.media",
]

CLASSISH_RE = re.compile(
    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*|"
    r"(?:[A-Za-z_][A-Za-z0-9_]*/)+[A-Za-z_][A-Za-z0-9_]+\.hx|"
    r"[A-Za-z_][A-Za-z0-9_]*\.hx"
)


@dataclass
class StringHit:
    offset: int
    text: str
    category: str


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def banner() -> None:
    print("===================================")
    print("      Haxe EXE Decompiler")
    print("===================================")


def fake_progress() -> None:
    print("\nDecompiling...")
    for i in range(101):
        print(f"\r{i:.2f}%/100.0%", end="", flush=True)
        time.sleep(0.015)
    print("\n")


def load_bytes(path: Path) -> bytes:
    return path.read_bytes()


def extract_strings(data: bytes, min_len: int = 4) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    for m in re.finditer(rb"[ -~]{%d,}" % min_len, data):
        try:
            out.append((m.start(), m.group(0).decode("ascii", errors="ignore")))
        except Exception:
            continue
    return out


def try_pe_info(path: Path) -> Dict[str, object]:
    info: Dict[str, object] = {}
    try:
        import pefile  # type: ignore
    except Exception:
        info["pefile_available"] = False
        return info

    try:
        pe = pefile.PE(str(path), fast_load=False)
        info["pefile_available"] = True
        info["machine"] = hex(pe.FILE_HEADER.Machine)
        info["timestamp"] = int(pe.FILE_HEADER.TimeDateStamp)
        info["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
        info["sections"] = [
            {
                "name": sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore"),
                "virt_addr": hex(sec.VirtualAddress),
                "virt_size": int(sec.Misc_VirtualSize),
                "raw_size": int(sec.SizeOfRawData),
            }
            for sec in pe.sections
        ]
        return info
    except Exception as e:
        info["pefile_available"] = True
        info["error"] = str(e)
        return info


def categorize_string(s: str) -> str:
    low = s.lower()
    if any(k.lower() in low for k in ["haxe", "hxcpp", "main.main", "__hxcpp", "__boot"]):
        return "haxe_runtime"
    if any(k.lower() in low for k in ["openfl", "lime", "flixel", "flx"]):
        return "engine"
    if ".hx" in low or "/" in s or "\\" in s or CLASSISH_RE.search(s):
        return "path_or_class"
    return "other"


def find_keyword_hits(strings: List[Tuple[int, str]]) -> Dict[str, List[StringHit]]:
    hits: Dict[str, List[StringHit]] = defaultdict(list)
    for off, s in strings:
        for kw in KEYWORDS:
            if kw.lower() in s.lower():
                hits[kw].append(StringHit(off, s, categorize_string(s)))
    return hits


def write_text_report(
    outdir: Path,
    path: Path,
    peinfo: Dict[str, object],
    strings: List[Tuple[int, str]],
    hits: Dict[str, List[StringHit]],
) -> None:
    report = []
    report.append(f"Target: {path}")
    report.append(f"Size: {path.stat().st_size} bytes")
    report.append("")
    report.append("PE info:")
    report.append(json.dumps(peinfo, indent=2))
    report.append("")
    report.append(f"Total printable strings: {len(strings)}")
    report.append("")
    report.append("Keyword hits:")
    for kw in KEYWORDS:
        count = len(hits.get(kw, []))
        report.append(f"  {kw}: {count}")
    report.append("")
    report.append("Useful strings (offset | category | text):")
    for off, s in strings:
        cat = categorize_string(s)
        if cat == "other":
            continue
        report.append(f"0x{off:08x} | {cat} | {s}")
    (outdir / "report.txt").write_text("\n".join(report), encoding="utf-8", errors="ignore")


def write_json(
    outdir: Path,
    path: Path,
    peinfo: Dict[str, object],
    strings: List[Tuple[int, str]],
    hits: Dict[str, List[StringHit]],
) -> None:
    payload = {
        "target": str(path),
        "size": path.stat().st_size,
        "pe": peinfo,
        "total_strings": len(strings),
        "strings": [
            {"offset": off, "text": s, "category": categorize_string(s)}
            for off, s in strings
        ],
        "keyword_hits": {
            kw: [asdict(h) for h in vals] for kw, vals in hits.items()
        },
    }
    (outdir / "extraction.json").write_text(
        json.dumps(payload, indent=2),
        encoding="utf-8",
        errors="ignore",
    )


def write_summary_text(
    outdir: Path,
    strings: List[Tuple[int, str]],
    hits: Dict[str, List[StringHit]],
) -> None:
    useful = []
    seen = set()
    for off, s in strings:
        cat = categorize_string(s)
        if cat == "other":
            continue
        key = (s, cat)
        if key in seen:
            continue
        seen.add(key)
        useful.append((off, cat, s))

    with (outdir / "useful_strings.txt").open("w", encoding="utf-8", errors="ignore") as f:
        for off, cat, s in useful:
            f.write(f"0x{off:08x} | {cat:<14} | {s}\n")

    counter = Counter(s for _, s in strings)
    with (outdir / "top_repeated_strings.txt").open("w", encoding="utf-8", errors="ignore") as f:
        for s, n in counter.most_common(500):
            if n < 2:
                break
            f.write(f"{n:6d} | {s}\n")

    for kw, vals in hits.items():
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", kw)
        with (outdir / f"hit_{safe}.txt").open("w", encoding="utf-8", errors="ignore") as f:
            for h in vals:
                f.write(f"0x{h.offset:08x} | {h.category:<14} | {h.text}\n")


def prompt_for_exe() -> Path:
    exe_path = input("\nEnter EXE Path: ").strip().strip('"')
    return Path(exe_path)


def prompt_yes_no() -> bool:
    choice = input("Do You Wana Decompile: Y/N ").strip().lower()
    return choice == "y"


def run_decompiler(exe: Path, outdir: Path, min_len: int = 4) -> int:
    if not exe.exists():
        print(f"[!] File not found: {exe}")
        return 1

    outdir.mkdir(parents=True, exist_ok=True)

    fake_progress()

    print(f"[*] Reading {exe} ...")
    data = load_bytes(exe)

    print("[*] Extracting printable strings ...")
    strings = extract_strings(data, min_len=min_len)
    print(f"[*] Found {len(strings)} printable strings")

    print("[*] Scanning for PE metadata ...")
    peinfo = try_pe_info(exe)

    print("[*] Looking for Haxe/OpenFL/Lime/Flixel signatures ...")
    hits = find_keyword_hits(strings)

    print("[*] Writing reports ...")
    write_text_report(outdir, exe, peinfo, strings, hits)
    write_json(outdir, exe, peinfo, strings, hits)
    write_summary_text(outdir, strings, hits)

    total_hits = sum(len(v) for v in hits.values())
    print(f"[+] Done. Keyword hits: {total_hits}")
    print(f"[+] Output folder: {outdir.resolve()}")
    print("[+] Open report.txt and useful_strings.txt first")
    return 0


def main() -> int:
    clear_screen()
    banner()

    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        exe = Path(sys.argv[1])
        outdir = Path("out")
        print(f"\nEXE Path: {exe}")
        print("Do You Wana Decompile: Y/N y")
        return run_decompiler(exe, outdir, min_len=4)

    exe = prompt_for_exe()
    if not prompt_yes_no():
        print("\nCancelled.")
        return 0

    outdir = Path("out")
    return run_decompiler(exe, outdir, min_len=4)


if __name__ == "__main__":
    raise SystemExit(main())