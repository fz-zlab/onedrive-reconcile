#!/usr/bin/env python3
"""Independently inspect outstanding exact paths, without recursive scans or file reads."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from reconcile import DATALESS, norm, valid_path, load_saved_audit, write_json
from targeted_rescan import plan, retry_plan, write_paths
from verify_representation import validate_sample_remote

def local_probe(root, relative):
    """Walk exact names via directory descriptors, falling back only to unique normalization."""
    parts=valid_path(relative).split("/")
    found=[]
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for index, requested in enumerate(parts):
            with os.scandir(fd) as entries:
                matches=[e.name for e in entries if norm(e.name)==norm(requested)]
            if requested in matches:
                name=requested
            elif len(matches)==1:
                name=matches[0]
            elif len(matches)>1:
                return {"status":"ambiguous_local_name","observed_parent":"/".join(found),"component":requested,"candidates":sorted(matches)}
            else:
                return {"status":"local_component_not_observed","observed_parent":"/".join(found),"component":requested}
            found.append(name)
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if index<len(parts)-1:
                if not stat.S_ISDIR(st.st_mode):
                    return {"status":"local_ancestor_type_conflict","observed_path":"/".join(found)}
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                os.close(fd);fd=child
            elif not stat.S_ISREG(st.st_mode):
                return {"status":"local_object_type_conflict","observed_path":"/".join(found)}
            else:
                return {"status":"local_exact_file" if found==parts else "local_normalized_file",
                        "observed_path":"/".join(found),"size":st.st_size,
                        "placeholder":bool(getattr(st,"st_flags",0)&DATALESS)}
    finally:os.close(fd)

def classify_cloud(raw, expected, relative):
    if not isinstance(raw,dict) or type(raw.get("IsDir")) is not bool:
        return "cloud_invalid_response"
    if raw["IsDir"]:
        return "cloud_object_type_conflict"
    if raw.get("Name") != relative.split("/")[-1]:
        return "cloud_name_variant_or_conflict"
    if type(raw.get("Size")) is not int or raw["Size"]!=expected["size"]:
        return "cloud_size_changed"
    if expected.get("id") and raw.get("ID")!=expected["id"]:
        return "cloud_id_changed_or_unavailable"
    known=expected["hashes"]
    live={k.lower().replace("-",""):v.lower() for k,v in (raw.get("Hashes") or {}).items() if isinstance(v,str) and v}
    common=set(live)&{k for k,v in known.items() if v}
    if any(live[k]!=known[k].lower() for k in common):
        return "cloud_checksum_changed"
    if not common:
        return "cloud_same_size_no_comparable_checksum"
    return "cloud_snapshot_checksum_match"

def cloud_probe(remote, relative, expected, timeout):
    try:
        r=subprocess.run(["rclone","lsjson",remote+valid_path(relative),"--stat","--hash","--no-mimetype",
                          "--retries","1","--low-level-retries","2"],
                         capture_output=True,text=True,timeout=timeout,check=False)
        if r.returncode:
            return {"status":"cloud_lookup_failed","returncode":r.returncode,"error":r.stderr}
        raw=json.loads(r.stdout)
        return {"status":classify_cloud(raw,expected,relative),"metadata":raw}
    except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
        return {"status":"cloud_lookup_error","error":str(exc)}

def inspect_one(root,remote,relative,expected,timeout):
    try:
        r=subprocess.run([sys.executable,str(Path(__file__).resolve()),"_local",str(root),relative],
                         capture_output=True,text=True,timeout=timeout,check=False)
        local=json.loads(r.stdout) if r.returncode==0 else {"status":"local_probe_error","error":r.stderr}
    except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
        local={"status":"local_probe_error","error":str(exc)}
    if local.get("status") in ("local_exact_file","local_normalized_file"):
        local["size_matches_snapshot"]=local["size"]==expected["size"]
    cloud=cloud_probe(remote,relative,expected,timeout) if remote else {"status":"not_checked"}
    return {"path":relative,"snapshot":expected,"local":local,"cloud":cloud}

def run(a):
    audit=a.audit.resolve(strict=True);root=a.local.resolve(strict=True);out=a.out.resolve()
    if out.exists() or out.parent!=audit or root==out or root in out.parents:
        raise ValueError("Output must be a new directory under the saved audit and outside OneDrive")
    if os.stat(audit).st_dev==os.stat(root).st_dev:
        raise ValueError("Output must be on a separate mounted filesystem")
    if not 1<=a.workers<=4 or not 10<=a.timeout<=300:
        raise ValueError("Workers must be 1-4 and per-probe timeout 10-300 seconds")
    summary=json.loads((audit/"summary.json").read_text())
    old=json.loads((audit/"local-inventory.json").read_text())
    if len(old)!=summary["local_entries"] or Path(summary["local_root"]).resolve()!=root:
        raise ValueError("Saved local count or root mismatch")
    cloud=load_saved_audit(audit,valid_path)
    remaining,_,_,_=plan(cloud,old,3)
    targets,_=retry_plan(audit,a.retry_from,remaining,old,12)
    if a.expected_count is not None and len(targets)!=a.expected_count:
        raise ValueError("Unexpected outstanding worklist count")
    provenance=validate_sample_remote(audit,summary,cloud,a.remote,a.source_audit) if a.remote else None
    out.mkdir(mode=0o700)
    write_paths(out/"worklist.tsv", targets)
    print(f"Checking {len(targets)} exact paths without opening file contents",flush=True)
    records=[]
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        futures={pool.submit(inspect_one,root,a.remote,p,cloud[p],a.timeout):i
                 for i,p in enumerate(sorted(targets),1)}
        for future in as_completed(futures):
            record=future.result()
            records.append(record)
            write_json(out/f"receipt-{futures[future]:05}.json",record)
            if len(records)%10==0 or len(records)==len(targets):
                print(f"{len(records)}/{len(targets)} local={dict(Counter(r['local']['status'] for r in records))} cloud={dict(Counter(r['cloud']['status'] for r in records))}",flush=True)
    records.sort(key=lambda x:x["path"])
    write_json(out/"remaining-evidence.json",records)
    still_unobserved={r["path"] for r in records if r["local"]["status"]=="local_component_not_observed"}
    cloud_confirmed={r["path"] for r in records if r["path"] in still_unobserved and r["cloud"]["status"]=="cloud_snapshot_checksum_match"}
    write_paths(out/"local-still-unobserved.tsv",still_unobserved)
    write_paths(out/"cloud-checksum-confirmed-local-unobserved.tsv",cloud_confirmed)
    result={"target_count":len(records),"snapshot_provenance":provenance,
            "local_status":dict(Counter(r["local"]["status"] for r in records)),
            "cloud_status":dict(Counter(r["cloud"]["status"] for r in records)),
            "local_size_mismatch":sum(r["local"].get("size_matches_snapshot") is False for r in records),
            "cloud_checksum_confirmed_local_unobserved":len(cloud_confirmed),
            "limitation":"Scoped path checks, not a current full inventory. Cloud lookup errors do not establish deletion, provider checksums do not establish local content equality, and metadata absence does not establish data loss."}
    write_json(out/"remaining-summary.json",result)
    print(json.dumps(result,indent=2))
    return 0

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("audit","local","out","retry-from"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--source-audit",type=Path)
    p.add_argument("--remote",help="Same read-only remote as original live audit; omit for local-only probes")
    p.add_argument("--expected-count",type=int)
    p.add_argument("--timeout",type=int,default=90)
    p.add_argument("--workers",type=int,default=2)
    a=p.parse_args(argv)
    try:return run(a)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print("Exact-path verification stopped:",exc,file=sys.stderr);return 1

if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="_local":
        try:print(json.dumps(local_probe(Path(sys.argv[2]),sys.argv[3])))
        except (OSError,ValueError) as exc:
            print(exc,file=sys.stderr);sys.exit(1)
    else:sys.exit(main())
