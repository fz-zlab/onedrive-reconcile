#!/usr/bin/env python3
"""Audit representation mismatches; optional bounded cloud-container samples."""
import argparse
from collections import Counter, defaultdict
import json
import hashlib
import stat
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import unicodedata
import zipfile
from reconcile import DATALESS, QuickXor, hashes, norm, valid_path, load_saved_audit, write_json
from targeted_rescan import plan
from verify_recovery_evidence import read_hashes
from preserve_discrepancies import signature

MAX_SAMPLE_BYTES = 16 * 1024 * 1024

def evidence(cloud, local):
    _, packages, names, _ = plan(cloud, local, 3)
    roots = {p[:-5]: p for p in packages}
    stats = {p: Counter() for p in roots}
    li, ci = defaultdict(list), defaultdict(list)
    for p, e in local.items():
        valid_path(p)
        li[norm(p)].append(p)
        parts = p.split("/")
        for n in range(1, len(parts)):
            parent = "/".join(parts[:n])
            if parent in roots:
                s = stats[parent]
                s["dirs" if e["kind"] == "dir" else "files"] += 1
                if e["kind"] == "file":
                    s["bytes"] += e["size"]
                    s["placeholders"] += bool(e.get("placeholder") or e.get("stat_flags", 0) & DATALESS)
    for p in cloud:
        ci[norm(p)].append(p)
    pkg = []
    for p in sorted(packages):
        q = p[:-5]
        s = stats[q]
        pkg.append({"cloud_path": p, "local_path": q, "cloud_bytes": cloud[p]["size"],
                    "cloud_hashes": cloud[p]["hashes"],
                    "local_files": s["files"], "local_dirs": s["dirs"],
                    "local_logical_bytes": s["bytes"], "local_placeholder_files": s["placeholders"],
                    "local_normalized_matches": li[norm(q)], "cloud_normalized_matches": ci[norm(p)],
                    "status": "package_representation_candidate" if s["files"] else "empty_package_candidate"})
    normalized = []
    for p in sorted(names):
        matches = li[norm(p)]
        r = {"cloud_path": p, "local_candidates": matches, "cloud_candidates": ci[norm(p)],
             "cloud_bytes": cloud[p]["size"], "cloud_hashes": cloud[p]["hashes"]}
        if len(matches) != 1 or len(ci[norm(p)]) != 1:
            r["status"] = "ambiguous_normalization"
        else:
            q = matches[0]
            e = local[q]
            r.update(local_path=q, local_bytes=e["size"],
                     local_placeholder=bool(e.get("placeholder") or e.get("stat_flags",0) & DATALESS),
                     variant="unicode_canonical" if unicodedata.normalize("NFC",p)==unicodedata.normalize("NFC",q) else "casefold_or_combined")
            r["status"] = ("unique_same_size_candidate" if e["kind"]=="file" and e["size"]==cloud[p]["size"]
                           else "type_or_size_conflict")
        normalized.append(r)
    return pkg, normalized

def checksum_status(size, calculated, expected_size, expected):
    if size != expected_size:
        return "size_conflict"
    common = sorted(set(calculated) & {k for k, v in expected.items() if v})
    if not common:
        return "no_comparable_hash"
    if any(calculated[k].lower() != expected[k].lower() for k in common):
        return "checksum_conflict"
    return "sha256_match" if "sha256" in common else "provider_checksum_match"

def hydrate_and_hash(root, relative, expected_size):
    """Explicitly requested file-data read, including an on-demand placeholder."""
    parts=valid_path(relative).split("/")
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd=child
        before=os.stat(parts[-1],dir_fd=fd,follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_size!=expected_size:
            raise ValueError("Current file type or size differs from inventory")
        identity=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_mode)
        with os.fdopen(os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd),"rb") as f:
            if identity(before)!=identity(os.fstat(f.fileno())):
                raise ValueError("File changed before reading")
            hs={k:QuickXor() if k=="quickxor" else hashlib.new(k) for k in ("sha256","quickxor","sha1","md5")}
            n=0
            while True:
                block=f.read(min(1024*1024,expected_size+1-n))
                if not block:break
                n+=len(block)
                if n>expected_size:raise ValueError("File grew while reading")
                for h in hs.values():h.update(block)
            after=os.fstat(f.fileno())
            now=os.stat(parts[-1],dir_fd=fd,follow_symlinks=False)
            if n!=expected_size or identity(before)!=identity(after) or signature(after)!=signature(now):
                raise ValueError("File changed during read")
            if getattr(after,"st_flags",0)&DATALESS:
                raise ValueError("File still marked dataless after read")
            return n,{k:h.hexdigest() for k,h in hs.items()}
    finally:os.close(fd)

def hydrate_worker(root, relative, expected_size):
    result=subprocess.run([sys.executable,str(Path(__file__).resolve()),"_hash-one",str(root),relative,str(expected_size)],
                          capture_output=True,text=True,timeout=180,check=False)
    if result.returncode:
        raise ValueError(result.stderr.strip() or "Local hash worker failed")
    return json.loads(result.stdout)

def sample_selection(pkg, count):
    selected, suffixes = [], set()
    for r in sorted(pkg, key=lambda x: (x["cloud_bytes"], x["cloud_path"])):
        if len(selected) >= count:
            break
        if not 0 < r["cloud_bytes"] <= MAX_SAMPLE_BYTES or not r["local_files"]:
            continue
        suffix = PurePosixPath(r["local_path"]).suffix.lower()
        if suffix not in suffixes:
            suffixes.add(suffix)
            selected.append(r)
    return selected

def format_hint(path):
    with path.open("rb") as f:
        magic = f.read(512)
    if zipfile.is_zipfile(path): return "zip"
    if magic.startswith(b"\x1f\x8b"): return "gzip"
    if magic.startswith(b"xar!"): return "xar"
    if magic.startswith(b"bplist00"): return "binary_plist"
    if magic[257:262] == b"ustar": return "tar"
    return "unknown"

def sample_one(remote, r, out, number):
    path = out / f"{number:04}.pkgf"
    receipt = {"cloud_path": r["cloud_path"], "object": path.name,
               "expected_bytes": r["cloud_bytes"]}
    try:
        # cat is read-only. Cap the byte stream against a changed cloud object.
        with path.open("xb") as f:
            result = subprocess.run(["rclone", "cat", remote + valid_path(r["cloud_path"]),
                                     "--count", str(r["cloud_bytes"]+1), "--log-level", "ERROR"],
                                    stdout=f, stderr=subprocess.PIPE, timeout=180, check=False)
            f.flush()
            os.fsync(f.fileno())
        if result.returncode:
            return {**receipt, "status":"download_error", "error":result.stderr.decode("utf-8","replace")}
        actual, st = hashes(path, ("sha256","quickxor","sha1","md5"))
        return {**receipt, "status":checksum_status(st.st_size,actual,r["cloud_bytes"],r["cloud_hashes"]),
                "bytes":st.st_size, "hashes":actual,"format_hint":format_hint(path)}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {**receipt, "status":"sample_error", "error":str(exc)}

def validate_sample_remote(audit, summary, cloud, remote, source_audit=None):
    """Bind a saved snapshot to its original live audit, without weakening checks."""
    if not remote or not remote.endswith(":") or remote.startswith("-"):
        raise ValueError("Sampling requires an explicitly selected read-only remote")
    source = audit
    if source_audit is not None:
        source = source_audit.resolve(strict=True)
        original = json.loads((source/"summary.json").read_text())
        if original.get("cloud_source") != "live rclone listing" or original.get("remote") != remote:
            raise ValueError("Source audit must be a live listing from the selected remote")
        if summary.get("remote") not in (None, remote):
            raise ValueError("Saved audit remote conflicts with source audit")
        if load_saved_audit(source,valid_path) != cloud:
            raise ValueError("Source audit cloud inventory does not exactly match the saved snapshot")
    elif summary.get("cloud_source") != "live rclone listing" or summary.get("remote") != remote:
        raise ValueError("Saved snapshot has no matching live remote provenance; pass --source-audit")
    return {"source_audit":str(source),"remote":remote,"exact_snapshot_match":True}

def run(a):
    audit = a.audit.resolve(strict=True)
    root = a.local.resolve(strict=True)
    out = a.out.resolve()
    if out.exists() or out.parent != audit or root == out or root in out.parents:
        raise ValueError("Output must be a new directory directly under the saved audit")
    if os.stat(audit).st_dev == os.stat(root).st_dev:
        raise ValueError("Reports must be on a separate mounted filesystem")
    summary = json.loads((audit/"summary.json").read_text())
    local = json.loads((audit/"local-inventory.json").read_text())
    if len(local)!=summary["local_entries"] or Path(summary["local_root"]).resolve()!=root:
        raise ValueError("Local inventory count or root does not match audit")
    cloud = load_saved_audit(audit, valid_path)
    pkg, normalized = evidence(cloud, local)
    provenance=validate_sample_remote(audit,summary,cloud,a.remote,a.source_audit) if a.sample_packages else None
    out.mkdir(mode=0o700)
    write_json(out/"package-candidates.json", pkg)
    write_json(out/"normalization-candidates.json", normalized)
    if a.hash_normalized or a.hydrate_normalized:
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for i,r in enumerate(normalized,1):
                if r["status"] != "unique_same_size_candidate":
                    continue
                if r["local_placeholder"] and not a.hydrate_normalized:
                    r["content_status"]="audit_placeholder_not_read"
                    continue
                try:
                    if a.hydrate_normalized:
                        n,h=hydrate_worker(root,r["local_path"],r["cloud_bytes"])
                    else:
                        n,h=read_hashes(fd,r["local_path"])
                    r.update(content_status=checksum_status(n,h,r["cloud_bytes"],r["cloud_hashes"]),local_hashes=h)
                except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
                    r.update(content_status="read_error",error=str(exc))
                write_json(out/f"normalized-receipt-{i:04}.json",r)
                print(f"Normalized file {i}/{len(normalized)}:",r["content_status"],flush=True)
        finally:
            os.close(fd)
        write_json(out/"normalization-content.json", normalized)
    samples=[]
    if a.sample_packages:
        folder=out/"sample-containers"
        folder.mkdir(mode=0o700)
        for i,r in enumerate(sample_selection(pkg,a.sample_packages),1):
            rec=sample_one(a.remote,r,folder,i)
            samples.append(rec)
            write_json(out/f"sample-receipt-{i:02}.json",rec)
            print(f"Package sample {i}: {rec['status']} ({rec.get('format_hint','unknown')})",flush=True)
    result={"sample_provenance":provenance,"package_candidates":len(pkg),"package_cloud_bytes":sum(r["cloud_bytes"] for r in pkg),
            "package_local_files":sum(r["local_files"] for r in pkg),
            "package_local_placeholder_files":sum(r["local_placeholder_files"] for r in pkg),
            "package_status":dict(Counter(r["status"] for r in pkg)),
            "normalization_candidates":len(normalized),
            "normalization_cloud_bytes":sum(r["cloud_bytes"] for r in normalized),
            "normalization_status":dict(Counter(r["status"] for r in normalized)),
            "normalization_audit_placeholders":sum(r.get("local_placeholder",False) for r in normalized),
            "normalization_content_status":dict(Counter(r.get("content_status","not_read") for r in normalized)),
            "sample_status":dict(Counter(r["status"] for r in samples)),
            "sample_formats":dict(Counter(r.get("format_hint","unknown") for r in samples)),
            "limitation":"Saved inventories, not a live reconciliation. Directory presence is not package-content equivalence. Sample checksums verify only cloud container bytes against the saved listing, not internal local files. No deletion authorization. Local data may be downloaded only when explicit hydration is requested."}
    write_json(out/"representation-summary.json",result)
    print(json.dumps(result,indent=2))
    return 0

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("audit","local","out"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--remote")
    p.add_argument("--source-audit",type=Path,help="Original live audit whose complete cloud inventory exactly matches a saved snapshot")
    p.add_argument("--sample-packages",type=int,choices=range(11),default=0)
    group=p.add_mutually_exclusive_group()
    group.add_argument("--hash-normalized",action="store_true",help="Read only audit-resident, currently non-dataless candidate files")
    group.add_argument("--hydrate-normalized",action="store_true",help="Explicitly allow on-demand downloads for the unique normalized file candidates only")
    a=p.parse_args(argv)
    try:
        return run(a)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print("Representation verification stopped:",exc,file=sys.stderr)
        return 1

if __name__=="__main__":
    if len(sys.argv)==5 and sys.argv[1]=="_hash-one":
        try:
            print(json.dumps(hydrate_and_hash(Path(sys.argv[2]),sys.argv[3],int(sys.argv[4]))))
        except (OSError,ValueError) as exc:
            print(exc,file=sys.stderr);sys.exit(1)
    else:sys.exit(main())
