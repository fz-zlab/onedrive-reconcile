#!/usr/bin/env python3
"""Preserve observed local-only file data outside OneDrive. Never modifies sources."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from datetime import datetime, timezone
from reconcile import DATALESS, valid_path

def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        h.update(block)
    return h.hexdigest()

def snapshot_candidates(audit):
    """Independently use both normalized inventories, not a classification guess."""
    with (audit / "local-inventory.json").open(encoding="utf-8") as f:
        local = json.load(f)
    with (audit / "cloud-inventory.json").open(encoding="utf-8") as f:
        cloud = json.load(f)
    with (audit / "summary.json").open(encoding="utf-8") as f:
        summary = json.load(f)
    if not isinstance(local, dict) or not isinstance(cloud, dict):
        raise ValueError("Expected normalized dictionary inventories")
    if (len(local) != summary["local_entries"] or len(cloud) != summary["cloud_entries"]):
        raise ValueError("Inventory entry counts disagree with audit summary")
    candidates = {}
    for p, item in local.items():
        valid_path(p)
        if item["kind"] != "file":
            continue
        other = cloud.get(p)
        if other is None or other["kind"] != "file" or other["size"] != item["size"]:
            candidates[p] = item
    return candidates, summary

def signature(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            getattr(st, "st_flags", 0), st.st_mode)

def open_file(root_fd, relative):
    """Walk using directory FDs: refuse symlinks in any component."""
    parts = valid_path(relative).split("/")
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        # Initial lstat avoids opening a known placeholder or special file.
        before = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Not a regular file")
        if getattr(before, "st_flags", 0) & DATALESS:
            raise ValueError("Current dataless placeholder")
        source = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            after = os.fstat(source)
            if signature(before) != signature(after) or getattr(after, "st_flags", 0) & DATALESS:
                raise ValueError("File changed between lstat and open")
        except BaseException:
            os.close(source)
            raise
        return fd, source, after
    except BaseException:
        os.close(fd)
        raise

def preserve_one(root_fd, relative, item, dst):
    record = {"path": relative, "audit_size": item["size"],
              "audit_placeholder": bool(item.get("placeholder"))}
    # Even if a previously flagged placeholder became hydrated, this run does
    # not assume it is unique or safe to read without a newer targeted audit.
    if item.get("placeholder") or item.get("stat_flags", 0) & DATALESS:
        return {**record, "status": "skipped_audit_placeholder"}
    if dst.exists() or dst.is_symlink():
        raise FileExistsError("Backup output collision")
    parent, source, before = open_file(root_fd, relative)
    try:
        h = hashlib.sha256()
        n = 0
        with os.fdopen(source, "rb") as src:
            source = None
            with dst.open("xb") as out:
                for block in iter(lambda: src.read(1024 * 1024), b""):
                    n += len(block)
                    h.update(block)
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
            after = os.fstat(src.fileno())
            now = os.stat(relative.split("/")[-1], dir_fd=parent, follow_symlinks=False)
            if signature(before) != signature(after) or signature(before) != signature(now) or n != before.st_size:
                raise ValueError("File changed during copy; backup bytes unverified")
        # Reopen independent destination readback, not only in-memory bytes.
        with dst.open("rb") as saved:
            if digest(saved) != h.hexdigest() or dst.stat().st_size != n:
                raise ValueError("Backup readback does not match")
        return {**record, "status": "verified_data_fork", "object": "objects/" + dst.name,
                "sha256": h.hexdigest(), "bytes": n, "mtime_ns": before.st_mtime_ns,
                "mode": stat.S_IMODE(before.st_mode), "changed_since_audit":
                (before.st_size != item["size"] or before.st_mtime_ns != item.get("mtime_ns"))}
    finally:
        if source is not None:
            os.close(source)
        os.close(parent)

def run(audit, local, out, execute):
    audit = audit.resolve(strict=True)
    local = local.resolve(strict=True)
    out = out.resolve()
    if local == out or local in out.parents or out in local.parents:
        raise ValueError("Backup must be outside the sync root")
    if not out.parent.is_dir():
        raise ValueError("Backup parent directory must exist and be on the intended mounted disk")
    if out.exists() or out.is_symlink():
        raise FileExistsError("Backup directory must be new")
    if os.stat(local).st_dev == os.stat(out.parent).st_dev:
        raise ValueError("Backup must be on a different mounted filesystem from local source")
    items, summary = snapshot_candidates(audit)
    if Path(summary["local_root"]).resolve() != local:
        raise ValueError("Local root does not match audit root")
    placeholders = sum(bool(v.get("placeholder") or v.get("stat_flags", 0) & DATALESS) for v in items.values())
    print(f"Selected {len(items):,} file candidates, {placeholders:,} audit placeholders skipped", flush=True)
    if not execute:
        print("Dry run only; nothing copied.")
        return 0
    out.mkdir(mode=0o700)
    (out / "objects").mkdir(mode=0o700)
    # Append-only manifest, including errors and checksums; numbered object names
    # avoid case-insensitive and long-path collisions on the external volume.
    counter = {}
    root_fd = os.open(local, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with (out / "manifest.jsonl").open("x", encoding="utf-8") as manifest:
            for i, (path, item) in enumerate(sorted(items.items()), 1):
                dst = out / "objects" / f"{i:08d}.bin"
                try:
                    r = preserve_one(root_fd, path, item, dst)
                except Exception as exc:
                    r = {"path": path, "status": "error", "error": str(exc),
                         "partial_object": "objects/" + dst.name if dst.exists() else None}
                manifest.write(json.dumps(r, ensure_ascii=True) + "\n")
                counter[r["status"]] = counter.get(r["status"], 0) + 1
                if i % 100 == 0 or i == len(items):
                    manifest.flush()
                    os.fsync(manifest.fileno())
                    print(f"{i:,}/{len(items):,} {counter}", flush=True)
            manifest.flush()
            os.fsync(manifest.fileno())
    finally:
        os.close(root_fd)
    result = {"timestamp": datetime.now(timezone.utc).isoformat(), "selected": len(items),
              "counts": counter, "audit": str(audit), "source": str(local),
              "warning": "Only file data forks verified. Resource forks, extended attributes, ACLs, empty directories and newly created files not covered. Audit placeholders skipped. No reset/deletion authorization."}
    with (out / "backup-summary.json").open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    print(json.dumps(result, indent=2))
    return 2 if counter.get("error", 0) else 0

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--audit", type=Path, required=True)
    p.add_argument("--local", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--execute", action="store_true", help="Copy file bytes to new external storage directory")
    a = p.parse_args()
    try:
        return run(a.audit, a.local, a.out, a.execute)
    except (OSError, ValueError, KeyError) as e:
        print(f"Preservation stopped: {e}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
