import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import stat
from types import SimpleNamespace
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
            with patch("reconcile.stream_cloud_listing",return_value=reconcile.cloud_json(records)):
                result=reconcile.main(["--local",str(root),"--remote","test:","--out",str(p/"report"),"--hash-local"])
            self.assertEqual(result,0)
            self.assertEqual(json.loads((p/"report"/"summary.json").read_text())["classifications"],{"hash_match":1})
    def test_headerless_and_malformed_legacy(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)/"old.tsv"
            p.write_text("a\t0\nb\t99\n")
            self.assertEqual(reconcile.cloud_tsv(p,True)["b"]["size"],99)
            for bad in ("a\t1\na\t1\n","a\t1\textra\n","a\t-1\n","a\t+1\n"):
                p.write_text(bad)
                with self.assertRaises(ValueError):
                    reconcile.cloud_tsv(p,True)

    def test_gap_is_scoped(self):
        cloud = {"blocked/a":entry(1),"elsewhere/a":entry(1)}
        rows = reconcile.compare({},cloud,True,False,["blocked"],False)
        self.assertEqual([r["classification"] for r in rows],["uncertain_cloud_only","cloud_only"])

    def test_dataless_skip(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); p=root/"a";p.write_bytes(b"x")
            original=p.stat()
            fake=SimpleNamespace(st_mode=stat.S_IFREG,st_size=0,st_mtime_ns=original.st_mtime_ns,
                                 st_flags=reconcile.DATALESS)
            class FakeEntry:
                name="a";path=str(p)
                def stat(self,follow_symlinks=False):return fake
            class FakeScan:
                def __enter__(self):return iter([FakeEntry()])
                def __exit__(self,*args):pass
            with patch("reconcile.os.scandir",return_value=FakeScan()),patch("reconcile.hashes") as h:
                items,errors,ignored=reconcile.scan_local(root,True)
            h.assert_not_called()
            self.assertTrue(items["a"]["placeholder"])
            self.assertEqual(reconcile.compare(items,{"a":entry(12)})[0]["classification"],"local_placeholder_unverified")

    def test_vault_excluded(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);v=p/"Personal Vault";v.mkdir();(v/"secret").touch()
            local,errors,ignored=reconcile.scan_local(p)
            self.assertEqual(local,{})
            self.assertEqual(ignored[0]["reason"],"Personal Vault excluded")
            self.assertEqual(reconcile.cloud_json([{"Path":"Personal Vault/x","IsDir":False,"Size":0}]),{})

    def test_bounded_real_subtrees(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/"nested").mkdir();(root/"nested"/"a").write_bytes(b"abc");(root/"b").touch()
            items,errors,ignored=reconcile.scan_bounded(root,workers=2)
            self.assertEqual(set(items),{"nested","nested/a","b"})
            self.assertEqual(errors,[])

    def test_bounded_timeout_subdivision(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);a=root/"a";b=a/"b";b.mkdir(parents=True)
            def fake_run(cmd,**kw):
                base=Path(cmd[3]); shallow=cmd[-1]=="1"
                if base==a and not shallow:
                    raise subprocess.TimeoutExpired(cmd,1)
                if base==root:
                    data=[{"a":entry(None,kind="dir")},[],[]]
                elif base==a:
                    data=[{"a/b":entry(None,kind="dir")},[],[]]
                else:
                    data=[{"a/b/file":entry(1)},[],[]]
                return subprocess.CompletedProcess(cmd,0,json.dumps(data),"")
            with patch("reconcile.subprocess.run",side_effect=fake_run):
                items,errors,ignored=reconcile.scan_bounded(root)
            self.assertEqual(set(items),{"a","a/b","a/b/file"})
            self.assertEqual(errors,[])

    def test_bounded_timeout_gap(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            with patch("reconcile.subprocess.run",side_effect=subprocess.TimeoutExpired("worker",1)):
                items,errors,ignored=reconcile.scan_bounded(root)
            self.assertEqual(items,{})
            self.assertEqual(errors[0]["path"],".")

    def test_recovery_rejects_snapshot_and_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);a=p/"audit";a.mkdir();(a/"summary.json").write_text(json.dumps({"incomplete_or_snapshot":True}))
            with patch("sys.argv",["recover.py","--audit",str(a),"--remote","test:","--path","file","--staging",str(p/"stage")]):
                self.assertEqual(recover.main(),1)
            self.assertFalse((p/"stage").exists())

if __name__=="__main__":
    unittest.main()
