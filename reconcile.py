#!/usr/bin/env python3
"""Read-only OneDrive/local inventory audit; no sync, move, or delete commands."""
import argparse
import csv
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import time
from progress import Progress
from local_rescan import repeated_local_scan, load_saved_audit
from cloud_strategy import choose_strategy, validate_delta_tree
import unicodedata
from collections import defaultdict, Counter
from datetime import datetime, timezone

VERSION = "1.4.0"
DATALESS = 0x40000000  # macOS SF_DATALESS File Provider flag

def excluded(p):
    return p.split("/")[0] == "Personal Vault"

def valid_path(p):
    if not isinstance(p, str) or not p or p.startswith("/") or any(
        x in ("", ".", "..") for x in p.split("/")
    ) or "\x00" in p or (len(p)>2 and p[1]==":" and p[2] in "/\\"):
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

def scan_local(root, content=False, hydrate=False, base=None, shallow=False):
    """Scan metadata without following links or opening dataless files by default."""
    items, errors, ignored = {}, [], []
    base = root if base is None else base
    def err(path, stage, e):
        errors.append({"path": path, "stage": stage, "error": str(e)})
    pending = [base]
    while pending:
        directory = pending.pop()
        prefix = directory.relative_to(root).as_posix()
        try:
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise OSError("Not a real directory")
            with os.scandir(directory) as it:
                entries = list(it)
        except OSError as e:
            err(prefix, "enumerate", e)
            continue
        for ent in entries:
            p = Path(ent.path)
            rel = p.relative_to(root).as_posix()
            if excluded(rel):
                ignored.append({"path": rel, "reason": "Personal Vault excluded"})
                continue
            try:
                valid_path(rel)
                st = ent.stat(follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode) or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    ignored.append({"path": rel, "reason": "symlink or non-regular object"})
                    continue
                isdir = stat.S_ISDIR(st.st_mode)
                if ent.name == ".DS_Store" and not isdir:
                    ignored.append({"path": rel, "reason": "Finder metadata"})
                    continue
                flags = getattr(st, "st_flags", 0)
                placeholder = not isdir and bool(flags & DATALESS)
                entry = {"kind": "dir" if isdir else "file",
                         "size": None if isdir else st.st_size,
                         "mtime_ns": st.st_mtime_ns, "hashes": {},
                         "stat_flags": flags, "placeholder": placeholder}
                if isdir and not shallow:
                    pending.append(p)
                elif content and not isdir and (hydrate or not placeholder):
                    try:
                        entry["hashes"], after = hashes(p, ("sha256", "sha1", "md5", "quickxor"))
                        if (st.st_size, st.st_ino, st.st_mtime_ns, st.st_ctime_ns) != (
                            after.st_size, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
                            raise OSError("File changed since inventory")
                        entry["placeholder"] = bool(getattr(after, "st_flags", 0) & DATALESS)
                    except OSError as e:
                        entry["hashes"] = {}
                        err(rel, "hash", e)
                put(items, rel, entry)
            except (OSError, ValueError) as e:
                err(rel, "stat", e)
    return items, errors, ignored

def scan_bounded(root, content=False, hydrate=False, timeout=120, workers=4, split_depth=4, checkpoint=None, progress=None, initial_bases=None):
    """A stalled File Provider directory cannot block the entire scan forever.

    Start with a shallow root scan. Run recursive subtree workers with hard
    timeouts. On timeout, discard incomplete worker output, enumerate that
    subtree shallowly, and subdivide until the explicit depth limit.
    """
    worker = Path(__file__).with_name("scanner.py")
    items, errors, ignored = {}, [], []
    finished = 0
    queued = 1  # root scan
    files = dirs = 0
    def notify(result, failure=None):
        nonlocal files, dirs, finished
        finished += 1
        if result:
            files += sum(x["kind"]=="file" for x in result[0].values())
            dirs += sum(x["kind"]=="dir" for x in result[0].values())
        if checkpoint:
            checkpoint(result, failure)
        if progress:
            progress.update(local_files=files,local_dirs=dirs,local_tasks_finished=finished,
                            local_tasks_queued=queued,local_errors=len(errors))
    if progress:
        progress.update(local_tasks_queued=queued)
    def run(base, shallow):
        cmd = [sys.executable, str(worker), str(root), str(base),
               str(int(content)), str(int(hydrate)), str(int(shallow))]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if proc.returncode:
                raise RuntimeError(proc.stderr[-1000:] or "worker failed")
            a,b,c = json.loads(proc.stdout)
            return (a,b,c), None
        except (subprocess.TimeoutExpired, OSError, RuntimeError, ValueError) as e:
            return None, {"path":base.relative_to(root).as_posix(),
                          "stage":"enumerate", "error":type(e).__name__ + ": worker incomplete"}
    def merge(result):
        a,b,c = result
        for p,e in a.items():
            put(items,p,e)
        errors.extend(b)
        ignored.extend(c)
        return [root/p for p,e in a.items() if e["kind"]=="dir"]
    if initial_bases is None:
        first, failure = run(root, True)
        if failure:
            errors.append(failure)
            notify(None,failure)
            return items,errors,ignored
        tasks = [(p,0) for p in merge(first)]
        queued += len(tasks)
        notify(first)
    else:
        # Explicit scoped scan; do not merge unscanned roots or claim coverage.
        bases = [Path(p) for p in initial_bases]
        if any(p!=root and root not in p.parents for p in bases):
            raise ValueError("Scoped target outside local root")
        if len(set(bases))!=len(bases) or any(a!=b and a in b.parents for a in bases for b in bases):
            raise ValueError("Scoped targets overlap")
        tasks=[(p,0) for p in bases]
        queued=len(tasks)
        if progress:progress.update(local_tasks_queued=queued)
    def work(task):
        base,depth = task
        result,failure = run(base,False)
        if not failure:
            return result, None, []
        result,shallow_failure = run(base,True)
        if shallow_failure:
            return None,shallow_failure,[]
        if depth >= split_depth:
            return result,failure,[]
        children = [(root/p,depth+1) for p,e in result[0].items() if e["kind"]=="dir"]
        return result,None,children
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        while tasks:
            next_tasks = []
            # Consume completed workers immediately; a stalled first task
            # must not hide progress from the other workers.
            futures = [pool.submit(work,task) for task in tasks]
            for future in concurrent.futures.as_completed(futures):
                result,failure,children = future.result()
                if result:
                    merge(result)
                if failure:
                    errors.append(failure)
                queued += len(children)
                notify(result,failure)
                next_tasks.extend(children)
            tasks = next_tasks
    return items,errors,ignored

def stream_cloud_listing(command, out, progress, validator=None, method=None):
    """Persist the actual listing incrementally; only certify a valid success.

    rclone lsjson emits a JSON array with one entry per line. Count parsed
    records as they arrive, and validate the entire array again before
    publishing a completed checkpoint. stderr is preserved privately.
    """
    partial = out/"cloud-listing.partial.json"
    files = dirs = 0
    digest = hashlib.sha256()
    last_sync = time.monotonic()
    records_since_sync = 0
    started = datetime.now(timezone.utc).isoformat()
    started_clock = time.monotonic()
    with partial.open("xb",buffering=0) as raw, (out/"rclone-stderr.log").open("xb") as stderr:
        proc = subprocess.Popen(command,stdout=subprocess.PIPE,stderr=stderr)
        try:
            for line in proc.stdout:
                raw.write(line)
                digest.update(line)
                stripped = line.strip()
                if stripped not in (b"",b"[",b"]",b"[]"):
                    # A format change or malformed record is not silently
                    # counted. Preserve the partial stream for diagnosis.
                    obj = json.loads(stripped.rstrip(b","))
                    if not isinstance(obj,dict) or type(obj.get("IsDir")) is not bool:
                        raise ValueError("Unexpected rclone listing record")
                    if obj["IsDir"]:
                        dirs += 1
                    else:
                        files += 1
                    records_since_sync += 1
                    progress.update(cloud_files=files,cloud_dirs=dirs)
                now = time.monotonic()
                if records_since_sync>=1000 or now-last_sync>=5:
                    os.fsync(raw.fileno())
                    last_sync = now
                    records_since_sync = 0
            code = proc.wait()
            if code:
                raise RuntimeError(f"rclone exited {code}; partial listing and stderr kept, not a valid inventory")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc.stdout:
                proc.stdout.close()
            os.fsync(raw.fileno())
            stderr.flush()
            os.fsync(stderr.fileno())
    with partial.open("r",encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data,list) or len(data)!=files+dirs:
        raise ValueError("Cloud record-count invariant failed")
    items = cloud_json(data)
    enumeration_seconds = time.monotonic()-started_clock
    if validator:
        validator(items)
    validation_seconds = time.monotonic()-started_clock-enumeration_seconds
    final = out/"cloud-listing.json"
    # New report directory, never replace an existing completed checkpoint.
    if final.exists() or final.is_symlink():
        raise ValueError("Completed cloud checkpoint already exists")
    partial.rename(final)
    write_json(out/"cloud-listing-complete.json", {
        "status":"complete","started":started,"finished":datetime.now(timezone.utc).isoformat(),
        "raw_files":files,"raw_dirs":dirs,"in_scope_entries":len(items),
        "sha256":digest.hexdigest(),"remote":command[2] if len(command)>2 else None,
        "listing_method":method,"duration_seconds":round(time.monotonic()-started_clock,1),
        "enumeration_seconds":round(enumeration_seconds,2),"validation_seconds":round(validation_seconds,2),
        "raw_entries_per_second":round((files+dirs)/max(enumeration_seconds,0.001),2),
        "note":"Complete successful listing, not an atomic or continuously current snapshot."
    })
    return items

def check_delta_root(items, strategy, out, progress):
    progress.phase("validate_delta_root")
    # One bounded, nonrecursive, independent request. No parallel calls to
    # Microsoft's API or automatic repeat on a throttled/failed check.
    checks = out/"root-validation"
    checks.mkdir(mode=0o700)
    raw = checks/"root-listing.json"
    with raw.open("xb") as stdout, (checks/"rclone-stderr.log").open("xb") as stderr:
        try:
            proc = subprocess.run(strategy["root_check"],stdout=stdout,stderr=stderr,timeout=180)
        except subprocess.TimeoutExpired as e:
            raise RuntimeError("Independent root verification timed out; delta listing not certified") from e
        if proc.returncode:
            raise RuntimeError("Independent root verification failed; delta listing not certified")
    with raw.open(encoding="utf-8") as f:
        direct = cloud_json(json.load(f))
    receipt = validate_delta_tree(items,direct)
    write_json(checks/"result.json",receipt)
    if receipt["status"]!="passed":
        raise ValueError("Delta listing disagrees with independent root/tree check; inspect root-validation/result.json and use walk if needed")


def load_cloud_checkpoint(path):
    if ".partial." in path.name:
        raise ValueError("Partial cloud checkpoint cannot be used as a comparison inventory")
    marker = path.with_name("cloud-listing-complete.json")
    if path.name=="cloud-listing.json":
        if not marker.is_file():
            raise ValueError("Cloud checkpoint lacks its completion marker")
        with marker.open(encoding="utf-8") as f:
            receipt = json.load(f)
        h = hashlib.sha256()
        with path.open("rb") as f:
            for block in iter(lambda:f.read(1024*1024),b""):
                h.update(block)
        if receipt.get("status")!="complete" or receipt.get("sha256")!=h.hexdigest():
            raise ValueError("Cloud checkpoint checksum mismatch")
    with path.open(encoding="utf-8") as f:
        return cloud_json(json.load(f))

def local_checkpoint_writer(stream):
    def save(result,failure):
        # One record per completed worker/task. Persistent failures are also
        # logged; absent records are not proof of absence.
        record = {"result":result,"failure":failure}
        json.dump(record,stream,ensure_ascii=True,separators=(",",":"))
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    return save

def cloud_json(data):
    if not isinstance(data, list):
        raise ValueError("Expected rclone lsjson array")
    items = {}
    for x in data:
        p = valid_path(x["Path"])
        if excluded(p):
            continue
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

def cloud_tsv(path, headerless=False):
    """Strict legacy TSV importer, accepting original headerless two-column form."""
    items = {}
    seen = set()
    with open(path, encoding="utf-8-sig", newline="") as f:
        r = csv.reader(f, delimiter="\t", strict=True)
        if headerless:
            width, pi, si = 2, 0, 1
        else:
            header = next(r, None)
            if not header or len(set(header)) != len(header) or "relative_path" not in header:
                raise ValueError("TSV needs unique headers including relative_path (or --legacy-headerless)")
            col = "cloud_logical_size" if "cloud_logical_size" in header else "logical_size"
            if col not in header:
                raise ValueError("TSV needs logical_size or cloud_logical_size")
            width,pi,si=len(header),header.index("relative_path"),header.index(col)
        for row in r:
            if len(row)!=width:
                raise ValueError("Malformed TSV field count")
            p = valid_path(row[pi])
            if p in seen:
                raise ValueError("Duplicate exact TSV path: " + repr(p))
            seen.add(p)
            if row[si]=="" and not headerless and col=="cloud_logical_size":
                continue
            if not row[si].isascii() or not row[si].isdigit():
                raise ValueError("Invalid nonnegative logical size")
            if excluded(p) or PurePosixPath(p).name==".DS_Store":
                continue
            put(items,p,{"kind":"file","size":int(row[si]),"hashes":{}})
    return items

def compare(local, cloud, incomplete=False, files_only=False, local_gaps=None, snapshot=False, local_absence_uncertain=False):
    if files_only:
        local = {p:x for p,x in local.items() if x["kind"]=="file"}
    groups = defaultdict(set)
    for p in local.keys() | cloud.keys():
        groups[norm(p)].add(p)
    gap_keys = {norm(g) for g in local_gaps or []}
    def covered_by_gap(p):
        pieces=norm(p).split("/")
        return "" in gap_keys or "." in gap_keys or any("/".join(pieces[:i]) in gap_keys for i in range(1,len(pieces)+1))
    rows = []
    for p in sorted(local.keys() | cloud.keys()):
        l, c = local.get(p), cloud.get(p)
        collisions = sorted(groups[norm(p)])
        match = ""
        if l is None:
            uncertain = snapshot or local_absence_uncertain or (incomplete if local_gaps is None else covered_by_gap(p))
            status = "uncertain_cloud_only" if uncertain else "cloud_only"
        elif c is None:
            status = "uncertain_local_only" if snapshot or (local_gaps is None and incomplete) else "local_only"
        elif l["kind"] != c["kind"]:
            status = "type_conflict"
        elif l["kind"] == "dir":
            status = "directory_present"
        elif l.get("placeholder") and not l["hashes"]:
            status = "local_placeholder_unverified"
        elif l["size"] != c["size"]:
            status = "size_conflict"
        else:
            common = set(l["hashes"]) & set(c["hashes"]) & {"sha256","sha1","md5","quickxor"}
            if common:
                match = ",".join(sorted(common))
                status = "hash_match" if all(l["hashes"][h]==c["hashes"][h] for h in common) else "hash_conflict"
            else:
                status = "same_size_unverified"
        exact_status = status
        if len(collisions) > 1:
            status = "name_collision_or_normalization"
        elif l and l.get("placeholder") and c is None and status=="local_only":
            status = "local_placeholder_only"
        rows.append({"relative_path":p,"classification":status,"exact_path_classification":exact_status,
                     "local_placeholder":bool(l and l.get("placeholder")),"local_logical_size":l["size"] if l else None,
                     "cloud_logical_size":c["size"] if c else None,"compared_hashes":match,
                     "name_variants":json.dumps(collisions,ensure_ascii=True) if len(collisions)>1 else ""})
    assert len(rows) == len(local.keys() | cloud.keys())
    return rows

def path_issues(items, threshold, root=None):
    for p in sorted(items):
        # Count decoded UTF-16 code units and UTF-8 component bytes separately.
        units = len(p.encode("utf-16-le",errors="surrogatepass"))//2
        max_component = max(len(os.fsencode(c)) for c in p.split("/"))
        absolute_bytes = len(os.fsencode(str(root/p))) if root else None
        if units >= threshold or max_component > 255 or (absolute_bytes is not None and absolute_bytes >= 1024):
            yield {"relative_path":p,"utf16_units":units,"max_component_bytes":max_component,"local_absolute_bytes":absolute_bytes}

def write_tsv(path, rows, columns):
    with path.open("x", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns, delimiter="\t", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
        f.flush()
        os.fsync(f.fileno())

def write_json(path, value):
    with path.open("x",encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=True, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())

def audit(args):
    raw_root = Path(args.local).expanduser()
    if raw_root.is_symlink():
        raise ValueError("Specify actual sync root, not a symlink")
    root = raw_root.resolve(strict=True)
    raw_out = Path(args.out).expanduser()
    if raw_out.exists() or raw_out.is_symlink():
        raise ValueError("Report directory must not exist")
    out = raw_out.resolve()
    if out == root or root in out.parents or out == Path.cwd().resolve() or Path.cwd().resolve() in out.parents:
        raise ValueError("Reports must be outside the scanned folder and current working directory")
    # Create the exclusive report folder before the first network operation.
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    print("Audit output:",out,flush=True)
    with Progress(out,args.progress_interval) as progress:
        return audit_into(args,root,out,progress)

def audit_into(args,root,out,progress):
    start = datetime.now(timezone.utc).isoformat()
    strategy = None
    if args.remote:
        if ":" not in args.remote or args.remote.startswith("-"):
            raise ValueError("Use an rclone remote, e.g. onedrive:")
        progress.phase("cloud_strategy")
        strategy = choose_strategy(args.remote,args.cloud_list_mode,args.cloud_debug)
        write_json(out/"cloud-strategy.json",strategy)
        print("Cloud listing method:",strategy["selected"],"("+strategy["reason"]+")",flush=True)
        progress.phase("cloud_listing")
        validator = (lambda items: check_delta_root(items,strategy,out,progress)) if strategy["selected"]=="delta" else None
        cloud = stream_cloud_listing(strategy["listing"],out,progress,validator,strategy["selected"])
        files_only = False
        source = "live rclone listing"
    elif args.saved_audit:
        progress.phase("load_saved_audit")
        cloud = load_saved_audit(args.saved_audit,valid_path)
        files_only = False
        source = "previous normalized audit inventory (not a live listing)"
    elif args.cloud_json:
        progress.phase("load_cloud_snapshot")
        cloud = load_cloud_checkpoint(Path(args.cloud_json))
        files_only = args.files_only
        source = "user-supplied JSON snapshot (completeness not independently verified)"
    else:
        progress.phase("load_cloud_snapshot")
        cloud = cloud_tsv(args.cloud_tsv, args.legacy_headerless)
        files_only = True
        source = "historical TSV (completeness not independently verified)"
    file_count = sum(x["kind"]=="file" for x in cloud.values())
    if args.expected_cloud_files is not None and file_count != args.expected_cloud_files:
        raise ValueError(f"Cloud count mismatch: expected {args.expected_cloud_files}, observed {file_count}")
    if not cloud and not args.allow_empty_cloud:
        raise ValueError("Empty cloud inventory; verify account/scope or explicitly allow empty")
    progress.update(cloud_files=file_count,cloud_dirs=len(cloud)-file_count)
    # This normalized snapshot is written before local scanning, even if
    # later work is interrupted.
    write_json(out/"cloud-inventory.json",cloud)
    if args.local_passes>1:
        local,errors,ignored,passes = repeated_local_scan(root,cloud,out,progress,args,scan_bounded,local_checkpoint_writer,write_json)
    else:
        progress.phase("local_scan")
        with (out/"local-checkpoints.jsonl").open("x",encoding="utf-8") as stream:
            local, errors, ignored = scan_bounded(root,args.hash_local,args.hydrate_placeholders,
                args.scan_timeout,args.workers,args.split_depth,local_checkpoint_writer(stream),progress)
        passes=[]
    write_json(out/"local-inventory.json",local)
    write_json(out/"scan-errors.json",errors)
    write_json(out/"ignored.json",ignored)
    progress.phase("compare")
    baseline = cloud_tsv(args.baseline_tsv) if args.baseline_tsv else None
    gaps = [x["path"] for x in errors if x.get("stage")!="hash"] + [x["path"] for x in ignored if x["reason"]=="symlink or non-regular object"]
    metadata_uncertain = sys.platform=="darwin" or args.local_passes>1
    missing_metadata = metadata_uncertain and any(p not in local for p in cloud)
    incomplete = bool(errors or gaps or not args.remote or missing_metadata or not local and not args.allow_empty_local)
    rows = compare(local,cloud,incomplete,files_only,gaps if local or args.allow_empty_local else ["."],not args.remote,metadata_uncertain)
    columns = ["relative_path","classification","exact_path_classification","local_logical_size","cloud_logical_size","local_placeholder","compared_hashes","name_variants"]
    progress.phase("write_reports")
    write_tsv(out/"reconciliation.tsv",rows,columns)
    write_tsv(out/"discrepancies.tsv",(r for r in rows if r["classification"] not in ("hash_match","directory_present","same_size_unverified")),columns)
    write_tsv(out/"unverified.tsv",(r for r in rows if r["classification"]=="same_size_unverified"),columns)
    write_tsv(out/"long-paths.tsv",path_issues(local.keys() | cloud.keys(),args.path_threshold,root),["relative_path","utf16_units","max_component_bytes","local_absolute_bytes"])
    write_tsv(out/"name-variants.tsv",(r for r in rows if r["name_variants"]),columns)
    write_tsv(out/"placeholders.tsv",(r for r in rows if r["local_placeholder"]),columns)
    write_tsv(out/"scan-gaps.tsv",({"relative_path":g} for g in sorted(set(gaps))),["relative_path"])
    if baseline is not None:
        current = {p:e for p,e in cloud.items() if e["kind"]=="file"}
        delta = []
        for p in sorted(baseline.keys() | current.keys()):
            a,b=baseline.get(p),current.get(p)
            status = "new" if a is None else "missing_now" if b is None else "size_changed" if a["size"]!=b["size"] else "same_size_unverified"
            delta.append({"relative_path":p,"baseline_size":a["size"] if a else None,"current_size":b["size"] if b else None,"classification":status})
        write_tsv(out/"baseline-delta.tsv",delta,["relative_path","baseline_size","current_size","classification"])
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
    summary = {"version":VERSION,"started":start,"finished":datetime.now(timezone.utc).isoformat(),"cloud_source":source,"cloud_listing_method":strategy["selected"] if strategy else "snapshot",
               "local_root":str(root),"remote":args.remote,"local_passes_completed":len(passes) or 1,"local_absence_metadata_uncertain":bool(missing_metadata),"local_entries":len(local),"local_files":sum(e["kind"]=="file" for e in local.values()),"cloud_entries":len(cloud),"scan_errors":len(errors),"ignored":len(ignored),
               "incomplete_or_snapshot":incomplete,"hashing_enabled":args.hash_local,"hydrate_placeholders":args.hydrate_placeholders,"excluded_scope":["Personal Vault",".DS_Store"],"cloud_files":file_count,"local_placeholders":sum(e.get("placeholder",False) for e in local.values()),"classifications":dict(Counter(r["classification"] for r in rows)),
               "warning":"Live enumeration is not an atomic snapshot. Same size is not proof of equal content."}
    write_json(out/"summary.json",summary)
    # Completion marker is intentionally distinct from equality, and absent if a
    # local scan/hash was incomplete or source was merely a snapshot.
    if not incomplete:
        with (out/"RECONCILIATION-COMPLETE.txt").open("x",encoding="utf-8") as f:
            f.write("Observed live inventory scan and output invariants complete; review summary for differences.\n")
            f.flush()
            os.fsync(f.fileno())
    print(json.dumps(summary,indent=2))
    result = 2 if incomplete or any(r["classification"] not in ("directory_present","hash_match") for r in rows) else 0
    progress.update(phase="finished",status="review_required" if result==2 else "finished")
    return result

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    parser.add_argument("--local",required=True,help="local synced root")
    g=parser.add_mutually_exclusive_group(required=True)
    g.add_argument("--remote",help="configured rclone OneDrive remote and matching folder")
    g.add_argument("--cloud-json",help="rclone lsjson snapshot")
    g.add_argument("--saved-audit",help="reuse normalized inventory and summary of earlier audit; no live requests")
    g.add_argument("--cloud-tsv",help="previous relative_path/logical_size inventory")
    parser.add_argument("--legacy-headerless",action="store_true",help="old two-column cloud TSV without header")
    parser.add_argument("--baseline-tsv",help="historical TSV to compare with current cloud inventory")
    parser.add_argument("--expected-cloud-files",type=int,help="fail if in-scope cloud file count differs")
    parser.add_argument("--allow-empty-local",action="store_true",help="explicitly accept empty local scope")
    parser.add_argument("--allow-empty-cloud",action="store_true",help="explicitly permit an empty cloud listing")
    parser.add_argument("--scan-timeout",type=float,default=120,help="seconds per bounded scan worker")
    parser.add_argument("--workers",type=int,default=4,help="number of concurrent subtree workers")
    parser.add_argument("--local-passes",type=int,default=3 if sys.platform=="darwin" else 1,help="maximum independent local metadata passes; macOS default 3")
    parser.add_argument("--local-retry-delay",type=float,default=30,help="seconds between local passes")
    parser.add_argument("--split-depth",type=int,default=4,help="maximum fallback subtree subdivisions")
    parser.add_argument("--files-only",action="store_true",help="JSON snapshot omitted folders")
    parser.add_argument("--out",required=True,help="new private report directory outside source and repo")
    parser.add_argument("--hash-local",action="store_true",help="read available files; known macOS placeholders skipped")
    parser.add_argument("--hydrate-placeholders",action="store_true",help="with --hash-local, also attempt known dataless files (may download them)")
    parser.add_argument("--cloud-list-mode",choices=["auto","delta","walk"],default="auto",help="auto uses supported OneDrive root delta; walk uses conventional traversal")
    parser.add_argument("--cloud-debug",action="store_true",help="private rclone diagnostic logging (may include filenames)")
    parser.add_argument("--progress-interval",type=float,default=15,help="seconds between progress heartbeats")
    parser.add_argument("--path-threshold",type=int,default=350,help="warning threshold, not a definitive provider limit")
    args=parser.parse_args(argv)
    try:
        if args.path_threshold < 1 or args.scan_timeout <= 0 or args.progress_interval <= 0 or not 1<=args.workers<=16 or args.split_depth<0 or not 1<=args.local_passes<=12 or args.local_retry_delay<0:
            raise ValueError("Invalid scan limits")
        if not args.remote and (args.cloud_list_mode!="auto" or args.cloud_debug):
            raise ValueError("Cloud listing options require a live remote")
        if args.hydrate_placeholders and not args.hash_local:
            raise ValueError("--hydrate-placeholders requires --hash-local")
        if args.legacy_headerless and not args.cloud_tsv:
            raise ValueError("--legacy-headerless requires --cloud-tsv")
        return audit(args)
    except KeyboardInterrupt:
        print("Audit interrupted; partial checkpoints retained. Do not treat them as complete.",file=sys.stderr)
        return 130
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,csv.Error) as e:
        print("Audit failed (do not treat partial results as complete): "+str(e),file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
