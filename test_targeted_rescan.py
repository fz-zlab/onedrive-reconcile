import tempfile
import json
import unittest
from pathlib import Path
from targeted_rescan import plan,safe_bases,retry_plan,write_paths
from reconcile import scan_bounded

def entry(kind="file"):return {"kind":kind,"size":1 if kind=="file" else None,"hashes":{}}
class TargetTests(unittest.TestCase):
    def test_plan(self):
        cloud={"A/d/a":entry(),"A/d/b":entry(),"B/p.pkgf":entry(),"B/Case":entry()}
        local={"A":entry("dir"),"A/d":entry("dir"),"B/p":entry("dir"),"B/case":entry()}
        remain,packages,norms,targets=plan(cloud,local,3)
        self.assertEqual(remain,{"A/d/a","A/d/b"})
        self.assertEqual(packages,{"B/p.pkgf"})
        self.assertEqual(norms,{"B/Case"})
        self.assertEqual(targets,["A/d"])
    def test_retry_plan(self):
        with tempfile.TemporaryDirectory() as t:
            audit=Path(t)
            prev=audit/"retry";prev.mkdir()
            (prev/"targeted-summary.json").write_text(json.dumps({"reports":[{"pass":3,"target_paths_still_not_observed":1}]}))
            (prev/"scoped-inventory-03.json").write_text(json.dumps({"A/d":entry("dir"),"A/d/seen":entry()}))
            write_paths(prev/"unobserved-03.tsv",{"A/d/missing"})
            old={"A":entry("dir")}
            original={"A/d/seen","A/d/missing"}
            remaining,targets=retry_plan(audit,prev,original,old,8)
            self.assertEqual(remaining,{"A/d/missing"})
            self.assertEqual(targets,["A/d"])
            with self.assertRaises(ValueError):
                retry_plan(audit,prev,{"A/d/seen"},old,8)
            (prev/"scoped-inventory-03.json").write_text(json.dumps({"A/d/missing":entry()}))
            with self.assertRaises(ValueError):
                retry_plan(audit,prev,original,old,8)

    def test_scoped_scan_only(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            for d in ("A","B"):
                (root/d).mkdir();(root/d/"f").write_text("a")
            result,errors,_=scan_bounded(root,initial_bases=[root/"A"])
            self.assertEqual(set(result),{"A/f"})
            self.assertEqual(errors,[])
    def test_reject_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/"a").mkdir();(root/"link").symlink_to(root/"a")
            with self.assertRaises(ValueError):safe_bases(root,["link"])
if __name__=="__main__":unittest.main()
