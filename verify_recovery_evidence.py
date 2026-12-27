#!/usr/bin/env python3
"""Read saved archives and preserved backup objects; compare with saved cloud hashes."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import os
from pathlib import Path
import sys
from preserve_discrepancies import open_file, signature
from reconcile import QuickXor, valid_path

ALGORITHMS = ("sha256", "sha1", "md5", "quickxor")

def read_hashes(root_fd, relative):
    parent, fd, before = open_file(root_fd, relative)
    try:
        with os.fdopen(fd, "rb") as f:
            fd = None
            hs = {k: QuickXor() if k=="quickxor" else hashlib.new(k) for k in ALGORITHMS}
            n = 0
            for data in iter(lambda:f.read(1024*1024), b""):
                n += len(data)
                for h in hs.values():h.update(data)
            after = os.fstat(f.fileno())
            current = os.stat(relative.split("/")[-1],dir_fd=parent,follow_symlinks=False)
            if signature(before)!=signature(after) or signature(before)!=signature(current) or n!=before.st_size:
                raise ValueError("File changed while reading")
        return n,{k:h.hexdigest() for k,h in hs.items()}
    finally:
        if fd is not None:os.close(fd)
        os.close(parent)

def create_index(cloud):
    idx=defaultdict(list)
    for p,v in cloud.items():
        if v["kind"]=="file":
            for k,h in v.get("hashes",{}).items():
                if k in ALGORITHMS and h:idx[(v["size"],k,h)].append(p)
    return idx

def compare_cloud(size, hs, cloud, index, proposed="", retained_prefix=""):
    # All common hashes must agree; prefer SHA256 and explicitly identify weak hashes.
    candidates=set()
    for h in ALGORITHMS:
        candidates.update(index.get((size,h,hs[h]),[]))
    proven=[]
    for p in sorted(candidates):
        known=cloud[p].get("hashes",{})
        comparable=[h for h in ALGORITHMS if known.get(h)]
        if comparable and all(known[h]==hs[h] for h in comparable):
            proven.append((p,comparable[0]))
    proposed_match=next((h for p,h in proven if p==proposed),"")
    preferred=[(p,h) for p,h in proven if retained_prefix and p.startswith(retained_prefix.rstrip("/") + "/")]
    return {"candidate_count":len(proven),"retained_tree_candidate_count":len(preferred),
            "retained_tree_candidates_sample":[{"path":p,"hash_algorithm":h} for p,h in preferred[:20]],"proposed_match_algorithm":proposed_match,
            "sha256_matches":sum(h=="sha256" for p,h in proven),
            "candidate_paths_sample":[{"path":p,"hash_algorithm":h} for p,h in proven[:20]]}

def run(a):
    audit=a.audit.resolve(strict=True)
    cross=a.cross.resolve(strict=True)
    archive=a.archive.resolve(strict=True)
    backup=a.preservation.resolve(strict=True)
    out=a.out.resolve()
    if out.exists() or any(out==p or p in out.parents for p in (archive,backup)):
        raise ValueError("Report directory must be new and outside source archives")
    if audit not in out.parents or os.stat(out.parent).st_dev != os.stat(audit).st_dev:
        raise ValueError("Report must be under audit on same mounted volume")
    cloud=json.loads((audit/"cloud-inventory.json").read_text())
    index=create_index(cloud)
    with (cross/"baseline-change-classification.tsv").open(encoding="utf-8") as f:
        history=[r for r in csv.DictReader(f,delimiter="\t") if r["baseline_status"]=="missing_now"]
    with (cross/"local-cloud-discrepancy-classification.tsv").open(encoding="utf-8") as f:
        old_paths={r["relative_path"] for r in csv.DictReader(f,delimiter="\t")
                   if r["side"]=="local" and r["classification"]=="old_Compton_consolidated_tree"}
    with (backup/"manifest.jsonl").open(encoding="utf-8") as f:
        preserved={r["path"]:r for r in map(json.loads,f)}
    # The supplied archive and backup are read-only. Reports never replace originals.
    out.mkdir(mode=0o700)
    ac=os.open(archive,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    bc=os.open(backup,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    counts=Counter()
    by_class=defaultdict(Counter)
    try:
        with (out/"historical-verification.jsonl").open("x",encoding="utf-8") as f:
            for i,r in enumerate(history,1):
                p=valid_path(r["relative_path"])
                result={"path":p,"classification":r["classification"],"proposed":r.get("candidate",""),
                        "baseline_size":int(r["baseline_size"])}
                try:
                    size,hs=read_hashes(ac,p)
                    result.update(archive_size=size,archive_sha256=hs["sha256"],archive_hashes=hs,
                                  baseline_size_matches=size==result["baseline_size"])
                    receipt=r.get("receipt_sha256","")
                    if receipt:result["receipt_sha256_matches"]=hs["sha256"]==receipt.lower()
                    result.update(compare_cloud(size,hs,cloud,index,result["proposed"]))
                    status="archive_bytes_read"
                except FileNotFoundError:status="not_at_exact_archive_path"
                except (OSError,ValueError) as e:status="archive_read_error";result["error"]=str(e)
                result["status"]=status
                counts[("historical",status)]+=1
                by_class[r["classification"]][status]+=1
                if result.get("baseline_size_matches"):by_class[r["classification"]]["baseline_size_matches"]+=1
                if result.get("proposed_match_algorithm"):by_class[r["classification"]]["proposed_cloud_hash_match"]+=1
                if result.get("baseline_size_matches"):counts[("historical","baseline_size_matches")]+=1
                if result.get("proposed_match_algorithm"):counts[("historical","proposed_cloud_hash_match")]+=1
                if result.get("receipt_sha256_matches"):counts[("historical","receipt_sha256_match")]+=1
                f.write(json.dumps(result,ensure_ascii=True)+"\n")
                if i%100==0:
                    f.flush()
                    print(f"Historical {i}/{len(history)}",flush=True)
        with (out/"preserved-old-tree-verification.jsonl").open("x",encoding="utf-8") as f:
            for p in sorted(old_paths):
                r=preserved.get(p,{})
                result={"path":p}
                try:
                    if r.get("status")!="verified_data_fork":raise ValueError("No verified preservation object")
                    size,hs=read_hashes(bc,r["object"])
                    if hs["sha256"]!=r["sha256"] or size!=r["bytes"]:raise ValueError("Preservation object differs from receipt")
                    result.update(backup_sha256=hs["sha256"],bytes=size,
                                  **compare_cloud(size,hs,cloud,index,retained_prefix=a.retained_prefix))
                    status="backup_verified_again"
                    if result["candidate_count"]:counts[("preserved_old_tree","cloud_hash_candidate")]+=1
                    if result["retained_tree_candidate_count"]:counts[("preserved_old_tree","retained_tree_hash_candidate")]+=1
                except (OSError,ValueError,KeyError) as e:status="backup_error";result["error"]=str(e)
                result["status"]=status
                counts[("preserved_old_tree",status)]+=1
                f.write(json.dumps(result,ensure_ascii=True)+"\n")
    finally:
        os.close(ac);os.close(bc)
    result={"historical_paths":len(history),"preserved_old_tree_paths":len(old_paths),
            "counts":{".".join(k):v for k,v in sorted(counts.items())},
            "by_historical_class":{k:dict(v) for k,v in sorted(by_class.items())},
            "limitation":"Saved December cloud metadata only; QuickXor/MD5/SHA1 matches are non-cryptographic or weaker evidence, not proof of identity; September baseline has no content hash. Missing exact archive path is not proof of data loss. No files changed."}
    (out/"verification-summary.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,indent=2))
    return 0

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("audit","cross","archive","preservation","out"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--retained-prefix",default="",help="Optional retained cloud tree, relative to drive root")
    try:return run(p.parse_args())
    except (OSError,ValueError,KeyError) as e:
        print("Verification stopped:",e,file=sys.stderr)
        return 1
if __name__=="__main__":sys.exit(main())
