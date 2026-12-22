#!/usr/bin/env python3
"""Inspect a ZIP archive for extraction hazards -- without extracting it.

Flags path-traversal entries (../), absolute paths, drive-letter paths,
symlink entries, duplicate names, and suspicious compression ratios
(zip bombs). Read-only: nothing is written to disk. Standard library only.
"""
import argparse, stat, sys, zipfile

def check_archive(path, max_ratio=100, max_total_mb=1024):
    """Return (problems, stats) for the archive at path."""
    problems, total_uncompressed, total_compressed, count = [], 0, 0, 0
    seen = set()
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            count += 1
            name = info.filename
            total_uncompressed += info.file_size
            total_compressed += info.compress_size
            if name in seen:
                problems.append(f"duplicate entry: {name}")
            seen.add(name)
            parts = name.replace("\\", "/").split("/")
            if ".." in parts:
                problems.append(f"path traversal: {name}")
            if name.startswith("/") or name.startswith("\\"):
                problems.append(f"absolute path: {name}")
            if len(name) >= 2 and name[1] == ":":
                problems.append(f"drive-letter path: {name}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                problems.append(f"symlink entry: {name}")
            if info.compress_size and info.file_size / info.compress_size > max_ratio \
                    and info.file_size > 10 * 1024 * 1024:
                problems.append(
                    f"suspicious ratio {info.file_size // info.compress_size}x: {name}")
    if total_uncompressed > max_total_mb * 1024 * 1024:
        problems.append(f"total uncompressed {total_uncompressed // (1024*1024)} MB "
                        f"exceeds limit {max_total_mb} MB")
    stats = {"entries": count, "uncompressed": total_uncompressed,
             "compressed": total_compressed}
    return problems, stats

def main(argv=None):
    p = argparse.ArgumentParser(description="Check a ZIP for extraction hazards (read-only).")
    p.add_argument("archives", nargs="+", help="ZIP files to inspect")
    p.add_argument("--max-ratio", type=int, default=100, help="flag entries above this ratio")
    p.add_argument("--max-total-mb", type=int, default=1024, help="flag archives expanding past this")
    a = p.parse_args(argv)
    bad = 0
    for path in a.archives:
        try:
            problems, stats = check_archive(path, a.max_ratio, a.max_total_mb)
        except (zipfile.BadZipFile, OSError) as e:
            print(f"{path}: ERROR {e}"); bad += 1; continue
        size = f"{stats['entries']} entries, {stats['uncompressed'] / 1e6:.1f} MB uncompressed"
        if problems:
            bad += 1
            print(f"{path}: UNSAFE ({size})")
            for prob in problems:
                print(f"  - {prob}")
        else:
            print(f"{path}: OK ({size})")
    return 1 if bad else 0

if __name__ == "__main__":
    raise SystemExit(main())
