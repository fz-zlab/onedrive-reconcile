#!/usr/bin/env python3
"""Stage one explicitly selected cloud file in a NEW external directory.
Never modifies OneDrive or overwrites an existing file.
"""
import argparse
import json
from pathlib import Path
import os
import subprocess
import sys
from reconcile import hashes, valid_path, norm, write_json

SUPPORTED = {"sha256", "sha1", "md5", "quickxor"}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--audit", required=True, help="completed audit report directory")
    p.add_argument("--remote", required=True, help="same rclone remote and root as the audit")
    p.add_argument("--path", required=True, help="exact selected cloud inventory relative path")
    p.add_argument("--staging", required=True, help="NEW directory outside OneDrive, preferably external disk")
    args = p.parse_args()
    try:
        rel = valid_path(args.path)
        if ":" not in args.remote or args.remote.startswith("-"):
            raise ValueError("Incorrect remote")
        audit = Path(args.audit).expanduser().resolve(strict=True)
        summary = json.loads((audit/"summary.json").read_text())
        if summary["incomplete_or_snapshot"] or summary["cloud_source"] != "live rclone listing" or not (audit/"RECONCILIATION-COMPLETE.txt").is_file():
            raise ValueError("Recovery requires complete live audit")
        if summary.get("remote") != args.remote:
            raise ValueError("Remote differs from audited root")
        cloud = json.loads((audit/"cloud-inventory.json").read_text())
        entry = cloud[rel]
        if entry["kind"] != "file":
            raise ValueError("Select a file, not a directory")
        if sum(norm(x)==norm(rel) for x in cloud) != 1:
            raise ValueError("Ambiguous normalized path")
        expected = {k:v for k,v in entry["hashes"].items() if k in SUPPORTED}
        if not expected:
            raise ValueError("No provider hash available; manual recovery required")
        raw_staging = Path(args.staging).expanduser()
        if raw_staging.exists() or raw_staging.is_symlink():
            raise ValueError("Staging directory must not exist")
        staging = raw_staging.resolve()
        root = Path(summary["local_root"])
        if staging==root or root in staging.parents or staging==audit or audit in staging.parents or (Path.cwd().resolve() in staging.parents):
            raise ValueError("Staging must be outside sync root, audit and repository")
        # New directory and exclusive file creation; no symlink traversal via relative path.
        staging.mkdir(mode=0o700, parents=False, exist_ok=False)
        remote = args.remote + ("" if args.remote.endswith((":", "/")) else "/") + rel
        tmp = staging/"candidate.partial"
        with tmp.open("xb") as f:
            subprocess.run(["rclone","cat",remote],stdout=f,check=True)
            f.flush()
            os.fsync(f.fileno())
        actual, st = hashes(tmp,tuple(sorted(set(expected)|{"sha256"})))
        if st.st_size!=entry["size"] or any(actual[h]!=v for h,v in expected.items()):
            raise ValueError("Download differs from audited size/hash; partial left for investigation")
        # Hardlink does not overwrite a preexisting target.
        final = staging/"verified-file"
        os.link(tmp,final)
        tmp.unlink()   # Only the tool-created temporary file, not a source.
        write_json(staging/"receipt.json",{"relative_path":rel,"size":st.st_size,"verified_hashes":actual})
        print("Verified candidate staged; review receipt.json before any manual restoration.")
        return 0
    except (OSError,ValueError,KeyError,TypeError,subprocess.CalledProcessError) as e:
        print("Recovery failed; do not restore any partial file: "+str(e),file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
