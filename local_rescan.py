"""Independent local metadata passes for lazily populated File Provider trees."""
import json
from pathlib import Path
import time

def repeated_local_scan(root,cloud,out,progress,args,scan,checkpoint_writer,write_json,sleep=time.sleep):
    previous=None
    stable=0
    passes=[]
    stop_reason="pass limit"
    cloud_files={p for p,e in cloud.items() if e["kind"]=="file"}
    for number in range(1,args.local_passes+1):
        progress.update(local_files=0,local_dirs=0,local_tasks_finished=0,
                        local_tasks_queued=0,local_errors=0,local_pass=number)
        progress.phase(f"local_scan_pass_{number}")
        checkpoint=out/("local-checkpoints.jsonl" if number==1 else f"local-checkpoints-pass-{number:02}.jsonl")
        with checkpoint.open("x",encoding="utf-8") as stream:
            local,errors,ignored=scan(root,args.hash_local,args.hydrate_placeholders,
                args.scan_timeout,args.workers,args.split_depth,checkpoint_writer(stream),progress)
        missing=cloud_files-local.keys()
        report={"pass":number,"local_entries":len(local),
                "local_files":sum(e["kind"]=="file" for e in local.values()),
                "cloud_file_paths_not_observed_locally":len(missing),"scan_errors":len(errors),
                "added_since_previous":len(local.keys()-previous.keys()) if previous is not None else None,
                "disappeared_since_previous":len(previous.keys()-local.keys()) if previous is not None else None,
                "changed_entries_since_previous":sum(local[p]!=previous[p] for p in local.keys()&previous.keys()) if previous is not None else None}
        stable=stable+1 if previous is not None and local==previous else 0
        report["consecutive_identical_transitions"]=stable
        passes.append(report)
        write_json(out/f"local-inventory-pass-{number:02}.json",local)
        write_json(out/f"local-errors-pass-{number:02}.json",errors)
        write_json(out/f"local-pass-receipt-{number:02}.json",passes)
        print("Local metadata pass:",json.dumps(report),flush=True)
        if not missing and not errors:
            stop_reason="all saved cloud file paths observed; no scan errors"
            break
        if stable>=2:
            stop_reason="three identical local inventories; unresolved absence is NOT proof of loss"
            break
        if number<args.local_passes:
            previous=local
            progress.phase("waiting_for_file_provider_metadata")
            sleep(args.local_retry_delay)
    write_json(out/"local-rescan-summary.json",{"passes":passes,"stop_reason":stop_reason,
        "note":"Final inventory is the last independent pass, never a union. Stable absence may be File Provider metadata not yet materialized."})
    return local,errors,ignored,passes

def load_saved_audit(audit,valid_path):
    audit=Path(audit).resolve(strict=True)
    summary=json.loads((audit/"summary.json").read_text(encoding="utf-8"))
    data=json.loads((audit/"cloud-inventory.json").read_text(encoding="utf-8"))
    if not isinstance(data,dict) or len(data)!=summary["cloud_entries"]:
        raise ValueError("Saved cloud inventory count differs from its summary")
    for p,e in data.items():
        valid_path(p)
        if e["kind"]=="file":
            if type(e["size"]) is not int or e["size"]<0:
                raise ValueError("Invalid saved cloud size")
        elif e["kind"]!="dir" or e["size"] is not None:
            raise ValueError("Invalid saved cloud entry type")
        if not isinstance(e.get("hashes"),dict):
            raise ValueError("Invalid saved cloud hashes")
    if sum(v["kind"]=="file" for v in data.values())!=summary["cloud_files"]:
        raise ValueError("Saved cloud file count differs from its summary")
    return data
