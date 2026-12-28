import unittest
import tempfile
from pathlib import Path
import hashlib
import json
from verify_representation import evidence, checksum_status, sample_selection, hydrate_worker, validate_sample_remote

def file(n=1, placeholder=False):
    return {"kind":"file","size":n,"hashes":{},"placeholder":placeholder}
def directory():
    return {"kind":"dir","size":None,"hashes":{}}

class RepresentationTests(unittest.TestCase):
    def test_inventory(self):
        cloud={"A.app.pkgf":file(90),"Empty.app.pkgf":file(5),"Café":file(4),"Case":file(2)}
        local={"A.app":directory(),"A.app/data":file(2,True),"Empty.app":directory(),
               "Cafe\u0301":file(4,True),"case":file(3)}
        p,n=evidence(cloud,local)
        self.assertEqual(len(p),2)
        self.assertEqual(p[0]["local_files"],1)
        self.assertEqual(p[0]["local_placeholder_files"],1)
        self.assertEqual(p[1]["status"],"empty_package_candidate")
        self.assertEqual(n[0]["status"],"unique_same_size_candidate")
        self.assertEqual(n[0]["variant"],"unicode_canonical")
        self.assertEqual(n[1]["status"],"type_or_size_conflict")
        self.assertEqual(len(sample_selection(p,3)),1)
    def test_ambiguous(self):
        _,n=evidence({"ABC":file(),"AbC":file()},{"abc":file()})
        self.assertTrue(all(r["status"]=="ambiguous_normalization" for r in n))
    def test_hashes(self):
        self.assertEqual(checksum_status(1,{"quickxor":"a"},1,{"quickxor":"a"}),"provider_checksum_match")
        self.assertEqual(checksum_status(1,{"quickxor":"a"},1,{"quickxor":"b"}),"checksum_conflict")
        self.assertEqual(checksum_status(1,{},2,{}),"size_conflict")
        self.assertEqual(checksum_status(1,{},1,{}),"no_comparable_hash")

    def test_worker(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            (root/"a").write_bytes(b"hello")
            n,h=hydrate_worker(root,"a",5)
            self.assertEqual(n,5)
            self.assertEqual(h["sha256"],hashlib.sha256(b"hello").hexdigest())
            (root/"link").symlink_to(root/"a")
            with self.assertRaises(ValueError):hydrate_worker(root,"link",5)
            with self.assertRaises(ValueError):hydrate_worker(root,"a",4)

    def test_saved_snapshot_provenance(self):
        with tempfile.TemporaryDirectory() as t:
            audit=Path(t)/"saved";audit.mkdir()
            original=Path(t)/"live";original.mkdir()
            data={"A":file()}
            live={"cloud_source":"live rclone listing","remote":"readonly:","cloud_files":1,"cloud_entries":1}
            saved={"cloud_source":"previous normalized audit inventory (not a live listing)","remote":None}
            (original/"summary.json").write_text(json.dumps(live))
            (original/"cloud-inventory.json").write_text(json.dumps(data))
            self.assertTrue(validate_sample_remote(audit,saved,data,"readonly:",original)["exact_snapshot_match"])
            self.assertTrue(validate_sample_remote(original,live,data,"readonly:")["exact_snapshot_match"])
            with self.assertRaises(ValueError):validate_sample_remote(audit,saved,data,"readonly:")
            with self.assertRaises(ValueError):validate_sample_remote(audit,saved,data,"different:",original)
            with self.assertRaises(ValueError):validate_sample_remote(audit,saved,{"A":file(2)},"readonly:",original)
