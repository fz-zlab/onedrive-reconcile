import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import reconcile
import recover

def entry(n, h=None, kind="file"):
    return {"kind":kind,"size":n,"hashes":h or {}}

class Reconciliation(unittest.TestCase):
    def test_both_directions(self):
        a={"a":entry(1),"b":entry(2),"same":entry(3),"diff":entry(3)}
        b={"c":entry(1),"same":entry(3),"diff":entry(4)}
        self.assertEqual({r["relative_path"]:r["classification"] for r in reconcile.compare(a,b)},
          {"a":"local_only","b":"local_only","c":"cloud_only","same":"same_size_unverified","diff":"size_conflict"})
    def test_fail_closed(self):
        self.assertEqual(reconcile.compare({},{"a":entry(0)},True)[0]["classification"],"uncertain_cloud_only")
    def test_hash_difference(self):
        a={"a":entry(1,{"sha256":"a"}),"b":entry(1,{"quickxor":"b"})}
        b={"a":entry(1,{"sha256":"x"}),"b":entry(1,{"quickxor":"b"})}
        self.assertEqual([r["classification"] for r in reconcile.compare(a,b)],["hash_conflict","hash_match"])
    def test_unicode_and_case(self):
        a={"Café.txt":entry(1)}; b={"CAFE\u0301.txt":entry(1)}
        self.assertEqual(set(r["classification"] for r in reconcile.compare(a,b)),{"name_collision_or_normalization"})
    def test_type_conflict(self):
        self.assertEqual(reconcile.compare({"d":entry(None,kind="dir")},{"d":entry(0)})[0]["classification"],"type_conflict")
    def test_cloud_validation(self):
        for name in ("/absolute","../escape","a/../b","a//b"):
            with self.assertRaises(ValueError):
                reconcile.cloud_json([{"Path":name,"IsDir":False,"Size":0}])
        with self.assertRaises(ValueError):
            reconcile.cloud_json([{"Path":"a","IsDir":False,"Size":0}]*2)
    def test_tsv_legacy(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"x.tsv";p.write_text("relative_path\tarchive_logical_size\tcloud_logical_size\tclassification\na\t3\t5\tsize_conflict\nb\t4\t\tlocal_only\n")
            self.assertEqual(reconcile.cloud_tsv(p),{"a":entry(5)})
    def test_local_metadata_and_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);(p/"a").write_bytes(b"x");(p/"link").symlink_to(p/"a");(p/".DS_Store").touch()
            items,errors,ignored=reconcile.scan_local(p)
            self.assertFalse(errors);self.assertEqual(set(items),{"a"});self.assertEqual(len(ignored),2)
            self.assertFalse(items["a"]["hashes"])
    def test_path_length(self):
        self.assertEqual(list(reconcile.path_issues(["abc","a"*351],350))[0]["utf16_units"],351)
    def test_quickxor_reference(self):
        q=reconcile.QuickXor();q.update(b"abc")
        self.assertEqual(q.hexdigest(),"6110c31800000000000000000300000000000000")
    def test_quickxor_chunking(self):
        data=bytes(range(256))*100
        a=reconcile.QuickXor();a.update(data)
        b=reconcile.QuickXor()
        for i in range(0,len(data),123):b.update(data[i:i+123])
        self.assertEqual(a.hexdigest(),b.hexdigest())
    def test_live_audit_integration(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);root=p/"local";root.mkdir();(root/"a").write_bytes(b"x")
            records=[{"Path":"a","Size":1,"IsDir":False,"Hashes":{"SHA-256":hashlib.sha256(b"x").hexdigest()}}]
            with patch("reconcile.run_rclone",return_value=json.dumps(records)):
                result=reconcile.main(["--local",str(root),"--remote","test:","--out",str(p/"report"),"--hash-local"])
            self.assertEqual(result,0)
            self.assertEqual(json.loads((p/"report"/"summary.json").read_text())["classifications"],{"hash_match":1})
    def test_recovery_rejects_snapshot_and_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);a=p/"audit";a.mkdir();(a/"summary.json").write_text(json.dumps({"incomplete_or_snapshot":True}))
            with patch("sys.argv",["recover.py","--audit",str(a),"--remote","test:","--path","file","--staging",str(p/"stage")]):
                self.assertEqual(recover.main(),1)
            self.assertFalse((p/"stage").exists())

if __name__=="__main__":
    unittest.main()
