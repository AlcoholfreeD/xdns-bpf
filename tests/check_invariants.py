#!/usr/bin/env python3
"""Static source, pin-hygiene, and packaging invariants for xdns-bpf."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def strip_c_comments_and_strings(src: str) -> str:
    pattern = re.compile(
        r'//.*?$|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
        re.DOTALL | re.MULTILINE,
    )

    def repl(match: re.Match[str]) -> str:
        text = match.group(0)
        if text.startswith(('"', "'")):
            return '""'
        return "\n" * text.count("\n")

    return pattern.sub(repl, src)


def check_tc_act_unspec_only() -> list[str]:
    errors: list[str] = []
    bpf_file = REPO_ROOT / "src" / "xdns_bpf.c"
    raw = bpf_file.read_text(encoding="utf-8")
    cleaned = strip_c_comments_and_strings(raw)
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        m = re.search(r"\b(TC_ACT_OK|TC_ACT_SHOT)\b", line)
        if m:
            errors.append(
                f"src/xdns_bpf.c:{lineno}: forbidden {m.group(1)}; TC filters must return TC_ACT_UNSPEC"
            )
    return errors


def check_no_system_calls() -> list[str]:
    errors: list[str] = []
    for c_file in sorted((REPO_ROOT / "src").glob("*.[ch]")):
        raw = c_file.read_text(encoding="utf-8")
        cleaned = strip_c_comments_and_strings(raw)
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            if re.search(r"\bsystem\s*\(", line):
                errors.append(
                    f"{c_file.relative_to(REPO_ROOT)}:{lineno}: forbidden system() call; use fork()+execvp()"
                )
    return errors


def check_map_pin_cleanup_parity() -> list[str]:
    errors: list[str] = []
    bpf_src = (REPO_ROOT / "src" / "xdns_bpf.c").read_text(encoding="utf-8")
    ctl_src = (REPO_ROOT / "src" / "xdns_ctl.c").read_text(encoding="utf-8")

    bpf_clean = strip_c_comments_and_strings(bpf_src)
    bpf_maps = re.findall(
        r"\}\s*([A-Za-z_][A-Za-z0-9_]*)\s+SEC\s*\(\s*\"\.maps\"\s*\)\s*;",
        bpf_src,
    )
    if not bpf_maps:
        errors.append("src/xdns_bpf.c: found 0 SEC(\".maps\") definitions")
        return errors

    # Extract cleanup_host_pins() body from src/xdns_ctl.c
    m = re.search(r"\bcleanup_host_pins\s*\([^)]*\)\s*\{", ctl_src)
    if not m:
        errors.append("src/xdns_ctl.c: missing cleanup_host_pins() function")
        return errors

    depth = 1
    pos = m.end()
    while pos < len(ctl_src) and depth > 0:
        if ctl_src[pos] == "{":
            depth += 1
        elif ctl_src[pos] == "}":
            depth -= 1
        pos += 1
    body = ctl_src[m.end() : pos - 1]

    cleanup_maps: set[str] = set()
    arr_match = re.search(r"\bmap_names\s*\[\s*\]\s*=\s*\{([^}]*)\}", body, re.DOTALL)
    if arr_match:
        cleanup_maps.update(re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"', arr_match.group(1)))

    # Also recognize direct "/<map_name>" pin unlinks inside cleanup_host_pins()
    for cand in bpf_maps:
        if re.search(rf'["/]{re.escape(cand)}"', body):
            cleanup_maps.add(cand)

    bpf_map_set = set(bpf_maps)
    missing = sorted(bpf_map_set - cleanup_maps)
    extra = sorted(cleanup_maps - bpf_map_set)
    if missing:
        errors.append(
            f"cleanup_host_pins() in src/xdns_ctl.c is missing SEC(\".maps\") pin cleanup for: {', '.join(missing)}"
        )
    if extra:
        errors.append(
            f"cleanup_host_pins() in src/xdns_ctl.c lists unknown maps not in src/xdns_bpf.c: {', '.join(extra)}"
        )
    _ = bpf_clean
    return errors


def check_packaging_scripts() -> list[str]:
    errors: list[str] = []
    scripts = [REPO_ROOT / "package_arch.sh", REPO_ROOT / "package_deb.sh"]
    for script in scripts:
        if not script.exists():
            errors.append(f"missing packaging script: {script.name}")
            continue
        content = script.read_text(encoding="utf-8")
        if "/etc/xdns/proxy_domains.txt" not in content:
            errors.append(f"{script.name}: must install /etc/xdns/proxy_domains.txt")
        if "/etc/xdns/domains.txt" in content:
            errors.append(f"{script.name}: stale /etc/xdns/domains.txt path found")

    shellcheck = shutil.which("shellcheck")
    if not shellcheck:
        fallback = Path.home() / ".local" / "bin" / "shellcheck"
        if fallback.is_file() and os.access(fallback, os.X_OK):
            shellcheck = str(fallback)
    if shellcheck:
        proc = subprocess.run(
            [shellcheck, *[str(s) for s in scripts if s.exists()]],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"shellcheck failed:\n{proc.stdout}{proc.stderr}".strip())
    return errors


def check_utf8_and_lf() -> list[str]:
    errors: list[str] = []
    exts = {".c", ".h", ".py", ".sh", ".txt", ".yml", ".yaml", ".md"}
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [
            d
            for d in dirs
            if d != ".git" and not d.startswith("build") and d != "CMakeFiles"
        ]
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix not in exts and fname != "CMakeLists.txt":
                continue
            raw = fpath.read_bytes()
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                errors.append(f"{fpath.relative_to(REPO_ROOT)}: invalid UTF-8 ({exc})")
                continue
            if b"\r\n" in raw:
                errors.append(f"{fpath.relative_to(REPO_ROOT)}: CRLF line endings found")
    return errors


def main() -> int:
    errors: list[str] = []
    errors.extend(check_tc_act_unspec_only())
    errors.extend(check_no_system_calls())
    errors.extend(check_map_pin_cleanup_parity())
    errors.extend(check_packaging_scripts())
    errors.extend(check_utf8_and_lf())

    if errors:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print("[PASS] xdns-bpf invariants verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
