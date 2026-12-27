import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from preserve_discrepancies import preserve_one, snapshot_candidates

class PreservationTests(unittest.TestCase):
    def test_selection_from_inventories(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            local={"local":{"kind":"file","size":1},"both":{"kind":"file","size":2},
                   "conflict":{"kind":"file","size":3},"dir":{"kind":"dir","size":None},
                   "placeholder":{"kind":"file","size":4,"placeholder":True}}
            cloud={"both":{"kind":"file","size":2},"conflict":{"kind":"file","size":5}}
            for name,value in [("cloud-inventory",cloud),("local-inventory",local),
                               ("summary",{"local_entries":len(local),"cloud_entries":len(cloud)})]:
                (p/(name+".json")).write_text(json.dumps(value))
            selected,_=snapshot_candidates(p)
            self.assertEqual(set(selected),{"local","placeholder","conflict"})
    def test_copy_verified_and_original_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); (p/"sub").mkdir();f=p/"sub"/"a";f.write_bytes(b"abc")
            fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
            try:
                result=preserve_one(fd,"sub/a",{"size":3,"mtime_ns":f.stat().st_mtime_ns},p/"backup")
                self.assertEqual(result["sha256"],hashlib.sha256(b"abc").hexdigest())
                self.assertEqual(result["status"],"verified_data_fork")
                self.assertEqual(f.read_bytes(),(p/"backup").read_bytes())
                with self.assertRaises(FileExistsError):
                    preserve_one(fd,"sub/a",{"size":3},p/"backup")
            finally:os.close(fd)
    def test_placeholder_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
            try:
                r=preserve_one(fd,"no-such-file",{"size":2,"placeholder":True},p/"backup")
                self.assertEqual(r["status"],"skipped_audit_placeholder")
                self.assertFalse((p/"backup").exists())
            finally:os.close(fd)
    def test_symlink_and_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); (p/"a").write_bytes(b"x");(p/"link").symlink_to(p/"a")
            (p/"dirlink").symlink_to(p,target_is_directory=True)
            fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
            try:
                for bad in ("link","../x","dirlink/a"):
                    with self.assertRaises((ValueError,OSError)):
                        preserve_one(fd,bad,{"size":1},p/"backup")
            finally:os.close(fd)
if __name__=="__main__":
    unittest.main()
