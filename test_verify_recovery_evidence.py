import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from reconcile import QuickXor
from verify_recovery_evidence import read_hashes, create_index, compare_cloud

class EvidenceTests(unittest.TestCase):
    def test_read_hashes(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);(p/"a").write_bytes(b"abc")
            fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
            try:
                n,hs=read_hashes(fd,"a")
                self.assertEqual(n,3)
                self.assertEqual(hs["sha256"],hashlib.sha256(b"abc").hexdigest())
                with self.assertRaises(FileNotFoundError):read_hashes(fd,"absent")
            finally:os.close(fd)
    def test_all_available_match(self):
        data=b"test";q=QuickXor();q.update(data)
        hs={k:hashlib.new(k,data).hexdigest() for k in ("sha256","sha1","md5")}
        hs["quickxor"]=q.hexdigest()
        cloud={"match":{"kind":"file","size":4,"hashes":{"quickxor":hs["quickxor"]}},
          "conflict":{"kind":"file","size":4,"hashes":{"quickxor":hs["quickxor"],"sha256":"wrong"}},
          "strong":{"kind":"file","size":4,"hashes":{"sha256":hs["sha256"]}},
          "wrongsize":{"kind":"file","size":5,"hashes":{"quickxor":hs["quickxor"]}}}
        r=compare_cloud(4,hs,cloud,create_index(cloud),"match")
        self.assertEqual(r["candidate_count"],2)
        self.assertEqual(r["proposed_match_algorithm"],"quickxor")
        self.assertEqual(r["sha256_matches"],1)
if __name__=="__main__":unittest.main()
