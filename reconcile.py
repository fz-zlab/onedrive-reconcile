#!/usr/bin/env python3
"""Read-only OneDrive/local inventory audit; no sync, move, or delete commands."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import unicodedata
from collections import defaultdict, Counter
from datetime import datetime, timezone

VERSION = "1.0.0"

def valid_path(p):
    if not isinstance(p, str) or not p or p.startswith("/") or any(
        x in ("", ".", "..") for x in p.split("/")
    ) or "\x00" in p:
        raise ValueError("Invalid relative path in inventory")
    return p

def norm(p):
    return unicodedata.normalize("NFC", p).casefold()

def put(items, p, entry):
    valid_path(p)
    if p in items:
        raise ValueError("Duplicate exact inventory path: " + repr(p))
    items[p] = entry

class QuickXor:
    """Microsoft QuickXorHash, encoded as lowercase hex like rclone."""
    def __init__(self):
        self.value = 0
        self.length = 0

    def update(self, block):
        mask = (1 << 160) - 1
        # A shift of 11 bits repeats every 160 input bytes. XOR each lane
        # with integer folding, then rotate its one-byte value into place.
        for lane in range(min(160, len(block))):
            lane_bytes = block[lane::160]
            data = int.from_bytes(lane_bytes, "little")
            shift = 8 * (1 << ((len(lane_bytes)-1).bit_length()-1)) if len(lane_bytes) > 1 else 0
            while shift >= 8:
                data ^= data >> shift
                shift //= 2
            byte = data & 255
            offset = ((self.length + lane) * 11) % 160
            self.value ^= ((byte << offset) | (byte >> (160-offset))) & mask
        self.length += len(block)

    def hexdigest(self):
        return (self.value ^ ((self.length & ((1<<64)-1)) << 96)).to_bytes(20,"little").hex()

def hashes(path, allowed):
    """Read bytes only when explicitly requested. Detect concurrent modification."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise OSError("Not a regular file")
        hs = {n: (QuickXor() if n == "quickxor" else hashlib.new(n)) for n in allowed}
        for block in iter(lambda: f.read(1024 * 1024), b""):
            for h in hs.values():
                h.update(block)
        after = os.fstat(f.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ino, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ino, after.st_ctime_ns
        ):
            raise OSError("File changed during hash")
        return {n: h.hexdigest() for n, h in hs.items()}, after

def scan_local(root, content=False):
    items, errors, ignored = {}, [], []
    if not root.is_dir() or root.is_symlink():
        raise ValueError("Local root must be a real directory")
    def err(e):
        errors.append({"path": str(getattr(e, "filename", "")), "error": str(e)})
    for base, dirs, files in os.walk(root, followlinks=False, onerror=err):
        for name in dirs + files:
            p = Path(base) / name
            rel = p.relative_to(root).as_posix()
            try:
                s = p.lstat()
                if stat.S_ISLNK(s.st_mode) or not (stat.S_ISDIR(s.st_mode) or stat.S_ISREG(s.st_mode)):
                    ignored.append({"path": rel, "reason": "symlink or non-regular object"})
                    if name in dirs:
                        dirs.remove(name)
                    continue
                if name == ".DS_Store" and stat.S_ISREG(s.st_mode):
                    ignored.append({"path": rel, "reason": "Finder metadata"})
                    continue
                entry = {"kind": "dir" if stat.S_ISDIR(s.st_mode) else "file",
                         "size": None if stat.S_ISDIR(s.st_mode) else s.st_size,
                         "mtime_ns": s.st_mtime_ns, "hashes": {}}
                if content and entry["kind"] == "file":
                    try:
                        entry["hashes"], after = hashes(p, ("sha256", "sha1", "md5", "quickxor"))
                        if (s.st_size, s.st_ino, s.st_mtime_ns, s.st_ctime_ns) != (
                            after.st_size, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
                            raise OSError("File changed since inventory")
                    except OSError as e:
                        entry["hashes"] = {}
                        err(e)
                put(items, rel, entry)
            except OSError as e:
                err(e)
    return items, errors, ignored

def run_rclone(args):
    # No shell and no credentials passed on command line. rclone handles OAuth.
    proc = subprocess.run(["rclone", *args], capture_output=True, text=True)
    if proc.returncode:
        raise RuntimeError("rclone failed; no valid cloud inventory: " + proc.stderr[-2000:])
    return proc.stdout

def cloud_json(data):
    if not isinstance(data, list):
        raise ValueError("Expected rclone lsjson array")
    items = {}
    for x in data:
        p = valid_path(x["Path"])
        if x.get("IsDir") is True:
            kind, size = "dir", None
        elif x.get("IsDir") is False:
            kind, size = "file", x["Size"]
            if type(size) is not int or size < 0:
                raise ValueError("Invalid logical file size")
            if PurePosixPath(p).name == ".DS_Store":
                continue
        else:
            raise ValueError("Invalid IsDir flag")
        hs = {k.lower().replace("-", ""): v.lower() for k,v in (x.get("Hashes") or {}).items() if isinstance(v,str) and v}
        put(items, p, {"kind":kind,"size":size,"hashes":hs,"mtime":x.get("ModTime"),"id":x.get("ID")})
    return items

def cloud_tsv(path):
    """Historical format: relative_path + logical_size or cloud_logical_size."""
    items = {}
    with open(path, encoding="utf-8-sig", newline="") as f:
        r = csv.DictReader(f, delimiter="\t")
        if not r.fieldnames or "relative_path" not in r.fieldnames:
            raise ValueError("TSV needs relative_path")
        col = "cloud_logical_size" if "cloud_logical_size" in r.fieldnames else "logical_size"
        if col not in r.fieldnames:
            raise ValueError("TSV needs logical_size or cloud_logical_size")
        for row in r:
            if row[col] == "":
                continue
            n = int(row[col])
            if n < 0:
                raise ValueError("Negative logical size")
            p = valid_path(row["relative_path"])
            if PurePosixPath(p).name == ".DS_Store":
                continue
            put(items,p,{"kind":"file","size":n,"hashes":{}})
    return items

def compare(local, cloud, incomplete=False, files_only=False):
    if files_only:
        local = {p:x for p,x in local.items() if x["kind"]=="file"}
    groups = defaultdict(set)
    for p in local.keys() | cloud.keys():
        groups[norm(p)].add(p)
    rows = []
    for p in sorted(local.keys() | cloud.keys()):
        l, c = local.get(p), cloud.get(p)
        collisions = sorted(groups[norm(p)])
        match = ""
        if len(collisions) > 1:
            status = "name_collision_or_normalization"
        elif l is None:
            status = "uncertain_cloud_only" if incomplete else "cloud_only"
        elif c is None:
            status = "uncertain_local_only" if incomplete else "local_only"
        elif l["kind"] != c["kind"]:
            status = "type_conflict"
        elif l["kind"] == "dir":
            status = "directory_present"
        elif l["size"] != c["size"]:
            status = "size_conflict"
        else:
            common = set(l["hashes"]) & set(c["hashes"]) & {"sha256","sha1","md5","quickxor"}
            if common:
                match = ",".join(sorted(common))
                status = "hash_match" if all(l["hashes"][h]==c["hashes"][h] for h in common) else "hash_conflict"
            else:
                status = "same_size_unverified"
        rows.append({"relative_path":p,"classification":status,"local_logical_size":l["size"] if l else None,
                     "cloud_logical_size":c["size"] if c else None,"compared_hashes":match,
                     "name_variants":json.dumps(collisions,ensure_ascii=True) if len(collisions)>1 else ""})
    assert len(rows) == len(local.keys() | cloud.keys())
    return rows

def path_issues(items, threshold):
    for p in sorted(items):
        # Count decoded UTF-16 code units and UTF-8 component bytes separately.
        units = len(p.encode("utf-16-le",errors="surrogatepass"))//2
        max_component = max(len(os.fsencode(c)) for c in p.split("/"))
        if units >= threshold or max_component > 255:
            yield {"relative_path":p,"utf16_units":units,"max_component_bytes":max_component}

def write_tsv(path, rows, columns):
    with path.open("x", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns, delimiter="\t", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

def write_json(path, value):
    with path.open("x",encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=True, indent=2)
        f.write("\n")

def audit(args):
    raw_root = Path(args.local).expanduser()
    if raw_root.is_symlink():
        raise ValueError("Specify actual sync root, not a symlink")
    root = raw_root.resolve(strict=True)
    out = Path(args.out).expanduser().resolve()
    if out == root or root in out.parents or out == Path.cwd().resolve() or Path.cwd().resolve() in out.parents:
        raise ValueError("Reports must be outside the scanned folder and current working directory")
    start = datetime.now(timezone.utc).isoformat()
    if args.remote:
        if ":" not in args.remote or args.remote.startswith("-"):
            raise ValueError("Use an rclone remote, e.g. onedrive:")
        cloud = cloud_json(json.loads(run_rclone(["lsjson", args.remote, "--recursive", "--hash"])))
        files_only = False
        source = "live rclone listing"
    elif args.cloud_json:
        cloud = cloud_json(json.loads(Path(args.cloud_json).read_text(encoding="utf-8")))
        files_only = args.files_only
        source = "user-supplied JSON snapshot (completeness not independently verified)"
    else:
        cloud = cloud_tsv(args.cloud_tsv)
        files_only = True
        source = "historical TSV (completeness not independently verified)"
    local, errors, ignored = scan_local(root, args.hash_local)
    # Run output is created only once. No output inside a sync root/repo.
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    incomplete = bool(errors or any(x["reason"] != "Finder metadata" for x in ignored) or not args.remote)
    rows = compare(local,cloud,incomplete,files_only)
    columns = ["relative_path","classification","local_logical_size","cloud_logical_size","compared_hashes","name_variants"]
    write_tsv(out/"reconciliation.tsv",rows,columns)
    write_tsv(out/"discrepancies.tsv",(r for r in rows if r["classification"] not in ("hash_match","directory_present","same_size_unverified")),columns)
    write_tsv(out/"unverified.tsv",(r for r in rows if r["classification"]=="same_size_unverified"),columns)
    write_json(out/"local-inventory.json",local)
    write_json(out/"cloud-inventory.json",cloud)
    write_json(out/"scan-errors.json",errors)
    write_json(out/"ignored.json",ignored)
    write_tsv(out/"long-paths.tsv",path_issues(local.keys() | cloud.keys(),args.path_threshold),["relative_path","utf16_units","max_component_bytes"])
    duplicate_rows = []
    for side, entries in (("local",local),("cloud",cloud)):
        groups = defaultdict(list)
        for p,e in entries.items():
            if e["kind"] == "file":
                for h in ("sha256","sha1","md5","quickxor"):
                    if e["hashes"].get(h):
                        groups[(h,e["hashes"][h],e["size"])].append(p)
                        break
        for (h,digest,size), paths in groups.items():
            if len(paths)>1:
                for p in sorted(paths):
                    duplicate_rows.append({"side":side,"hash_type":h,"hash":digest,"size":size,"relative_path":p})
    write_tsv(out/"duplicate-candidates.tsv",duplicate_rows,["side","hash_type","hash","size","relative_path"])
    summary = {"version":VERSION,"started":start,"finished":datetime.now(timezone.utc).isoformat(),"cloud_source":source,
               "local_root":str(root),"remote":args.remote,"local_entries":len(local),"cloud_entries":len(cloud),"scan_errors":len(errors),"ignored":len(ignored),
               "incomplete_or_snapshot":incomplete,"hashing_enabled":args.hash_local,"classifications":dict(Counter(r["classification"] for r in rows)),
               "warning":"Live enumeration is not an atomic snapshot. Same size is not proof of equal content."}
    write_json(out/"summary.json",summary)
    print(json.dumps(summary,indent=2))
    return 2 if incomplete or any(r["classification"] not in ("directory_present","hash_match") for r in rows) else 0

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--local",required=True,help="local synced root")
    g=parser.add_mutually_exclusive_group(required=True)
    g.add_argument("--remote",help="configured rclone OneDrive remote and matching folder")
    g.add_argument("--cloud-json",help="rclone lsjson snapshot")
    g.add_argument("--cloud-tsv",help="previous relative_path/logical_size inventory")
    parser.add_argument("--files-only",action="store_true",help="JSON snapshot omitted folders")
    parser.add_argument("--out",required=True,help="new private report directory outside source and repo")
    parser.add_argument("--hash-local",action="store_true",help="read file bytes (can hydrate cloud-only placeholders and consume significant disk/network)")
    parser.add_argument("--path-threshold",type=int,default=350,help="warning threshold, not a definitive provider limit")
    args=parser.parse_args(argv)
    try:
        if args.path_threshold < 1:
            raise ValueError("Path threshold must be positive")
        return audit(args)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as e:
        print("Audit failed (do not treat partial results as complete): "+str(e),file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
