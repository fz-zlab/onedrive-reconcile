import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from local_rescan import repeated_local_scan,load_saved_audit
from reconcile import compare,valid_path

def entry(size=1):
    return {"kind":"file","size":size,"hashes":{}}

class RepeatedScanTests(unittest.TestCase):
    def test_growing_inventory_and_no_union(self):
        with tempfile.TemporaryDirectory() as t:
            out=Path(t)
            snapshots=[({"old":entry()},[],[]),({"a":entry()},[],[]),({"a":entry(),"b":entry()},[],[])]
            scanner=Mock(side_effect=snapshots)
            args=SimpleNamespace(local_passes=6,local_retry_delay=30,hash_local=False,
                hydrate_placeholders=False,scan_timeout=180,workers=4,split_depth=4)
            def write(p,v):p.write_text(json.dumps(v))
            result,_,_,reports=repeated_local_scan(out,{"a":entry(),"b":entry()},out,Mock(),args,scanner,Mock(),write,Mock())
            self.assertEqual(set(result),{"a","b"})
            self.assertEqual(len(reports),3)
            self.assertEqual(reports[1]["disappeared_since_previous"],1)
            self.assertEqual(reports[-1]["cloud_file_paths_not_observed_locally"],0)
    def test_uncertain_metadata_absence(self):
        r=compare({},{"a":entry()},False,False,[],False,True)
        self.assertEqual(r[0]["classification"],"uncertain_cloud_only")
    def test_saved_audit_validates_counts(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            (p/"cloud-inventory.json").write_text(json.dumps({"a":entry()}))
            (p/"summary.json").write_text(json.dumps({"cloud_files":1,"cloud_entries":1}))
            self.assertEqual(load_saved_audit(p,valid_path),{"a":entry()})
            (p/"summary.json").write_text(json.dumps({"cloud_files":2,"cloud_entries":1}))
            with self.assertRaises(ValueError):load_saved_audit(p,valid_path)

if __name__=="__main__":unittest.main()
