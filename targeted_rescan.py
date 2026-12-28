#!/usr/bin/env python3
"""Retry metadata enumeration only in subtrees with unobserved cloud file paths."""
import argparse
from collections import Counter
import csv
import json
import os
from pathlib import Path
import stat
import sys
import time
from reconcile import load_saved_audit, valid_path, norm, scan_bounded, local_checkpoint_writer, write_json
from progress import Progress

def plan(cloud,local,depth):
    local_file_norm={norm(p) for p,v in local.items() if v["kind"]=="file"}
    missing={p for p,v in cloud.items() if v["kind"]=="file" and p not in local}
    package={p for p in missing if p.endswith(".pkgf") and local.get(p[:-5],{}).get("kind")=="dir"}
    normalized={p for p in missing-package if norm(p) in local_file_norm}
    remaining=missing-package-normalized
    targets=set()
    for p in remaining:
        parts=p.split("/")[:-1]
        # Scan at most depth levels deep, falling back to a known ancestor.
        for n in range(min(depth,len(parts)),0,-1):
            prefix="/".join(parts[:n])
            if local.get(prefix,{}).get("kind")=="dir":
                targets.add(prefix)
                break
        else:targets.add(".")
    if "." in targets:
        targets={"."}
    else:
        targets={p for p in targets if not any("/".join(p.split("/")[:i]) in targets for i in range(1,len(p.split("/"))))}
    return remaining,package,normalized,sorted(targets)

def safe_bases(root,targets):
    bases=[]
    for rel in targets:
        p=root
        if rel!=".":
            for part in valid_path(rel).split("/"):
                p=p/part
                if not stat.S_ISDIR(p.lstat().st_mode):
                    raise ValueError("Target ancestor is not a real directory: "+rel)
        bases.append(p)
    return bases

def write_paths(p,paths):
    with p.open("x",encoding="utf-8",newline="") as f:
        w=csv.writer(f,delimiter="\t")
        w.writerow(["relative_path"])
        w.writerows([x] for x in sorted(paths))

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("audit","local","out"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--passes",type=int,default=3)
    p.add_argument("--delay",type=float,default=30)
    p.add_argument("--depth",type=int,default=3)
    p.add_argument("--workers",type=int,default=4)
    p.add_argument("--scan-timeout",type=float,default=180)
    a=p.parse_args(argv)
    try:
        if not 1<=a.passes<=12 or not 1<=a.depth<=5 or not 1<=a.workers<=16 or a.delay<0 or a.scan_timeout<=0:
            raise ValueError("Invalid pass or worker limits")
        audit=a.audit.resolve(strict=True);root=a.local.resolve(strict=True);out=a.out.resolve()
        if out.exists() or audit not in out.parents or root==out or root in out.parents:
            raise ValueError("New report must be under existing audit, outside sync root")
        if os.stat(audit).st_dev==os.stat(root).st_dev or os.stat(out.parent).st_dev!=os.stat(audit).st_dev:
            raise ValueError("Reports must remain on a separate mounted filesystem")
        old=json.loads((audit/"local-inventory.json").read_text())
        summary=json.loads((audit/"summary.json").read_text())
        if len(old)!=summary["local_entries"] or Path(summary["local_root"]).resolve()!=root:
            raise ValueError("Saved local count or root does not match audit")
        cloud=load_saved_audit(audit,valid_path)
        remaining,packages,normalized,targets=plan(cloud,old,a.depth)
        print(f"Retry {len(remaining):,} unobserved file paths in {len(targets):,} scoped subtrees; {len(packages):,} package and {len(normalized):,} normalization candidates excluded from retry, not verified.",flush=True)
        bases=safe_bases(root,targets)
        out.mkdir(mode=0o700)
        write_json(out/"target-plan.json",{"expected_paths":len(remaining),"package_candidates":len(packages),"normalization_candidates":len(normalized),"targets":targets})
        write_paths(out/"package-candidates.tsv",packages)
        write_paths(out/"normalization-candidates.tsv",normalized)
        reports=[]
        prev=None
        with Progress(out,15) as progress:
            progress.update(cloud_files=len(remaining))
            for i in range(1,a.passes+1):
                progress.update(local_files=0,local_dirs=0,local_tasks_finished=0,local_tasks_queued=0,local_errors=0)
                progress.phase(f"targeted_pass_{i}")
                with (out/f"checkpoints-{i:02}.jsonl").open("x",encoding="utf-8") as f:
                    observed,errors,ignored=scan_bounded(root,False,False,a.scan_timeout,a.workers,4,local_checkpoint_writer(f),progress,initial_bases=bases)
                found={x for x in remaining if observed.get(x,{}).get("kind")=="file"}
                new_local={x for x,v in observed.items() if v["kind"]=="file" and x not in old and x not in cloud}
                report={"pass":i,"target_paths_seen":len(found),"target_paths_still_not_observed":len(remaining-found),
                        "new_local_only_paths":len(new_local),"scan_errors":len(errors),
                        "newly_seen_since_previous_pass":len(found-prev) if prev is not None else None,
                        "no_longer_seen_since_previous_pass":len(prev-found) if prev is not None else None}
                reports.append(report)
                write_json(out/f"scoped-inventory-{i:02}.json",observed)
                write_json(out/f"scan-errors-{i:02}.json",errors)
                write_paths(out/f"unobserved-{i:02}.tsv",remaining-found)
                write_paths(out/f"new-local-only-{i:02}.tsv",new_local)
                write_json(out/f"pass-receipt-{i:02}.json",reports)
                print("Targeted metadata pass:",json.dumps(report),flush=True)
                if not remaining-found and not errors:break
                prev=found
                if i<a.passes:time.sleep(a.delay)
            write_json(out/"targeted-summary.json",{"reports":reports,"scope":"Only selected missing-path subtrees, saved cloud snapshot; not a full reconciliation. No deletion authorization."})
            progress.update(phase="finished",status="review_required")
        return 0
    except (OSError,ValueError,KeyError,TypeError) as e:
        print("Targeted scan stopped:",e,file=sys.stderr)
        return 1
if __name__=="__main__":sys.exit(main())
