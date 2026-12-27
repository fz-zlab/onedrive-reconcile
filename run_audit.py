#!/usr/bin/env python3
"""Run a read-only audit with reports on an explicitly mounted external volume."""
import argparse
import csv
from datetime import datetime
import os
from pathlib import Path
import subprocess
import sys

from reconcile import cloud_tsv

def choose_baseline(base, count, explicit=None):
    if explicit:
        paths = [explicit]
    else:
        paths = sorted(base.glob("Final-Archive-vs-Cloud-Reconciliation*/reconciliation.tsv"))
    candidates = []
    for path in paths:
        if not explicit and (path.is_symlink() or path.parent.is_symlink() or base.resolve() not in path.resolve().parents):
            raise ValueError("Unsafe baseline location: " + str(path))
        if not (path.parent / "RECONCILIATION-COMPLETE.txt").is_file():
            continue
        # The historic expected count refers to raw valid cloud entries, before
        # excluding the explicitly out-of-scope Vault and Finder metadata.
        with path.open(encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f, delimiter="\t")
            fields = reader.fieldnames or []
            size_col = "cloud_logical_size" if "cloud_logical_size" in fields else "logical_size"
            if "relative_path" not in fields or size_col not in fields:
                raise ValueError("Unrecognized baseline format: " + str(path))
            raw_count = sum(bool(row[size_col]) for row in reader)
        inventory = cloud_tsv(path)
        if count is None or raw_count == count:
            candidates.append((path, inventory))
    if not candidates:
        raise ValueError("No completed baseline matches the requested count")
    if any(inventory != candidates[0][1] for _, inventory in candidates[1:]):
        raise ValueError("Conflicting completed baselines; select one explicitly")
    return candidates[0][0]

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssd", required=True, help="mounted external volume root")
    parser.add_argument("--local", default=str(Path.home()/"Library/CloudStorage/OneDrive-Personal"))
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--remote", help="matching configured read-only rclone remote")
    source.add_argument("--saved-audit",type=Path,help="reuse earlier normalized audit; offline comparison, not live cloud")
    source.add_argument("--cloud-json", type=Path, help="previous completed cloud snapshot on SSD; not a fresh live listing")
    parser.add_argument("--baseline", type=Path, help="completed historical reconciliation.tsv; optional")
    parser.add_argument("--baseline-count", type=int, help="find completed historical baseline with this cloud file count")
    parser.add_argument("--scan-timeout", type=float, default=180)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--local-passes", type=int, default=3 if sys.platform=="darwin" else 1)
    parser.add_argument("--local-retry-delay", type=float, default=30)
    parser.add_argument("--cloud-list-mode",choices=["auto","delta","walk"],default="auto")
    parser.add_argument("--cloud-debug",action="store_true")
    parser.add_argument("--progress-interval",type=float,default=15)
    args = parser.parse_args(argv)
    try:
        volume = Path(args.ssd).expanduser().resolve(strict=True)
        if not os.path.ismount(volume) or volume == Path(volume.anchor):
            raise ValueError("SSD must be a mounted volume root, not the system root")
        base = volume/"OneDrive-Reconciliation"
        if base.is_symlink():
            raise ValueError("Audit base may not be a symbolic link")
        base.mkdir(mode=0o700, exist_ok=True)
        if base.stat().st_dev != volume.stat().st_dev:
            raise ValueError("Audit destination is on a different volume")
        baseline = None
        if args.baseline or args.baseline_count is not None:
            if args.baseline_count is not None and args.baseline_count < 0:
                raise ValueError("Baseline count must be nonnegative")
            explicit = args.baseline.expanduser().resolve(strict=True) if args.baseline else None
            if explicit is not None and (volume not in explicit.parents or explicit.stat().st_dev!=volume.stat().st_dev):
                raise ValueError("Explicit baseline must be on the selected SSD")
            baseline = choose_baseline(base,args.baseline_count,explicit)
            if volume not in baseline.resolve().parents or baseline.stat().st_dev!=volume.stat().st_dev:
                raise ValueError("Baseline is not on the selected SSD")
        out = base/("Audit-"+datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
        script = Path(__file__).resolve().with_name("reconcile.py")
        cmd = [sys.executable,str(script),"--local",args.local,"--out",str(out),
               "--scan-timeout",str(args.scan_timeout),"--workers",str(args.workers),
               "--progress-interval",str(args.progress_interval),"--local-passes",str(args.local_passes),"--local-retry-delay",str(args.local_retry_delay)]
        if args.remote:
            cmd.extend(["--remote",args.remote,"--cloud-list-mode",args.cloud_list_mode])
            if args.cloud_debug:
                cmd.append("--cloud-debug")
        else:
            if args.cloud_list_mode!="auto" or args.cloud_debug:
                raise ValueError("Cloud listing options require a live remote")
            checkpoint = (args.saved_audit or args.cloud_json).expanduser().resolve(strict=True)
            if volume not in checkpoint.parents or checkpoint.stat().st_dev != volume.stat().st_dev:
                raise ValueError("Cloud snapshot must be on selected SSD")
            cmd.extend(["--saved-audit" if args.saved_audit else "--cloud-json",str(checkpoint)])
        if baseline:
            cmd.extend(["--baseline-tsv",str(baseline)])
            print("Historical baseline:",baseline,flush=True)
        print("Audit output:",out,flush=True)
        result = subprocess.run(cmd,cwd=script.parent)
        if result.returncode == 2:
            print("Audit finished with discrepancies or incomplete verification. Review the reports.",flush=True)
        elif result.returncode == 0:
            print("Audit completed; review the summary.",flush=True)
        else:
            print("Audit failed. Do not treat any partial report as complete.",file=sys.stderr)
        return result.returncode
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as e:
        print("Runner stopped: "+str(e),file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
