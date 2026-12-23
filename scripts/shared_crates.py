#!/usr/bin/env python3
"""Keep the read-only copies of shared code in step with their owner, wpmmcc-client.

    shared_crates.py check                    copies match shared.lock.json (run in CI)
    shared_crates.py compare --from DIR       which copies differ from a client checkout
    shared_crates.py sync --from DIR          replace the copies and rewrite the lock

`check` needs no other repository. `sync` refuses a client checkout with uncommitted changes
to shared paths, so the recorded commit always describes the copied content.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "shared.lock.json"
SKIP = {"target", "node_modules", "__pycache__", ".DS_Store"}


def files(tree: pathlib.Path) -> list[pathlib.Path]:
    if tree.is_file():
        return [tree]
    found = []
    for path in sorted(tree.rglob("*")):
        if SKIP & set(path.relative_to(tree).parts):
            continue
        if path.is_symlink():
            sys.exit(f"error: symlinks are not allowed in shared code: {path}")
        if path.is_file():
            found.append(path)
    return found


def digest(tree: pathlib.Path) -> str:
    if not tree.exists():
        return "missing"
    total = hashlib.sha256()
    for path in files(tree):
        name = path.name if tree.is_file() else path.relative_to(tree).as_posix()
        total.update(f"{name}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    return total.hexdigest()


def load() -> dict:
    if not LOCK.is_file():
        sys.exit(f"error: {LOCK.name} not found; this repository holds no shared copies")
    lock = json.loads(LOCK.read_text())
    if lock.get("schema_version") != 1:
        sys.exit(f"error: unsupported {LOCK.name} schema_version")
    return lock


def git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def check(lock: dict) -> int:
    bad = [e["path"] for e in lock["copies"] if digest(ROOT / e["path"]) != e["sha256"]]
    for path in bad:
        print(f"changed: {path}")
    if bad:
        print(f"Shared copies are read-only here. Change them in {lock['owner']}, then run sync.")
        return 1
    print(f"ok: {len(lock['copies'])} shared copies match {lock['owner']} {lock['source_commit'][:12]}")
    return 0


def compare(lock: dict, source: pathlib.Path) -> int:
    behind = [e for e in lock["copies"] if digest(source / e["source"]) != digest(ROOT / e["path"])]
    for entry in behind:
        print(f"differs: {entry['path']} <- {entry['source']}")
    print(f"{len(behind)} of {len(lock['copies'])} shared copies differ from {source}")
    return 1 if behind else 0


def sync(lock: dict, source: pathlib.Path) -> int:
    paths = [e["source"] for e in lock["copies"]]
    dirty = git(source, "status", "--porcelain", "--", *paths)
    if dirty:
        sys.exit(f"error: commit these changes in {lock['owner']} first:\n{dirty}")
    for entry in lock["copies"]:
        src, dst = source / entry["source"], ROOT / entry["path"]
        if not src.exists():
            sys.exit(f"error: {src} does not exist")
        if digest(src) != digest(dst):
            if dst.is_dir():
                shutil.rmtree(dst)
            for path in files(src):
                target = dst if src.is_file() else dst / path.relative_to(src)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
            print(f"updated: {entry['path']}")
        entry["sha256"] = digest(dst)
    lock["source_commit"] = git(source, "rev-parse", "HEAD")
    LOCK.write_text(json.dumps(lock, indent=2, ensure_ascii=False) + "\n")
    return check(lock)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["check", "compare", "sync"])
    parser.add_argument("--from", dest="source", type=pathlib.Path, help="path of a wpmmcc-client checkout")
    args = parser.parse_args()
    lock = load()
    if args.command == "check":
        return check(lock)
    if args.source is None or not (args.source / "crates").is_dir():
        parser.error("--from must point to a wpmmcc-client checkout")
    return (compare if args.command == "compare" else sync)(lock, args.source.resolve())


if __name__ == "__main__":
    sys.exit(main())
