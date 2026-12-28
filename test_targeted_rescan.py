import tempfile
import unittest
from pathlib import Path
from targeted_rescan import plan,safe_bases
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
