import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from run_audit import choose_baseline, main

class RunnerTests(unittest.TestCase):
    def make(self,root,suffix,rows,complete=True):
        d=root/("Final-Archive-vs-Cloud-Reconciliation"+suffix);d.mkdir()
        p=d/"reconciliation.tsv"
        p.write_text("relative_path\tcloud_logical_size\n"+rows)
        if complete:(d/"RECONCILIATION-COMPLETE.txt").touch()
        return p
    def test_ignore_partial_and_wrong_count(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            self.make(root,"-partial","a\t1\n",False)
            self.make(root,"-wrong","a\t1\nb\t2\n")
            p=self.make(root,"-correct","a\t1\n")
            self.assertEqual(choose_baseline(root,1),p)
    def test_fail_conflicting(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            self.make(root,"-a","a\t1\n")
            p=self.make(root,"-b","a\t2\n")
            with self.assertRaises(ValueError):choose_baseline(root,1)
            self.assertEqual(choose_baseline(root,1,p),p)
    def test_identical_complete(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            p=self.make(root,"-a","a\t1\nb\t2\n")
            self.make(root,"-b","b\t2\na\t1\n")
            self.assertEqual(choose_baseline(root,2),p)
    def test_unmounted_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            with patch("run_audit.os.path.ismount",return_value=False):
                self.assertEqual(main(["--ssd",t,"--remote","read-only:"]),1)
            self.assertFalse((Path(t)/"OneDrive-Reconciliation").exists())
if __name__=="__main__":
    unittest.main()
