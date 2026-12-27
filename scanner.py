"""Internal bounded scan worker. Use reconcile.py rather than calling directly."""
import json
from pathlib import Path
import sys
from reconcile import scan_local

if __name__ == "__main__":
    root, base = map(Path, sys.argv[1:3])
    if base != root and root not in base.parents:
        raise ValueError("Worker directory outside selected root")
    content, hydrate, shallow = map(lambda v: v=="1", sys.argv[3:6])
    print(json.dumps(scan_local(root, content, hydrate, base, shallow), ensure_ascii=True))
