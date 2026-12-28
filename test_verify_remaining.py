import tempfile
import unittest
from pathlib import Path
from verify_remaining import local_probe,classify_cloud,inspect_one

class RemainingTests(unittest.TestCase):
    def test_path_probe(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            (root/"A").mkdir()
            (root/"A"/"file").write_text("abc")
            self.assertEqual(local_probe(root,"A/file")["status"],"local_exact_file")
            self.assertEqual(local_probe(root,"a/FILE")["status"],"local_normalized_file")
            self.assertEqual(local_probe(root,"A/missing")["status"],"local_component_not_observed")
            (root/"link").symlink_to(root/"A")
            self.assertEqual(local_probe(root,"link/file")["status"],"local_ancestor_type_conflict")
            self.assertEqual(local_probe(root,"A")["status"],"local_object_type_conflict")
            item={"size":3,"hashes":{}}
            r=inspect_one(root,None,"A/file",item,10)
            self.assertTrue(r["local"]["size_matches_snapshot"])
            self.assertEqual(r["cloud"]["status"],"not_checked")
    def test_cloud_metadata(self):
        item={"size":3,"id":"123","hashes":{"quickxor":"abc"}}
        obj={"Name":"file","IsDir":False,"Size":3,"ID":"123","Hashes":{"QuickXor":"ABC"}}
        self.assertEqual(classify_cloud(obj,item,"A/file"),"cloud_snapshot_checksum_match")
        self.assertEqual(classify_cloud(dict(obj,Size=4),item,"A/file"),"cloud_size_changed")
        self.assertEqual(classify_cloud(dict(obj,ID="xxx"),item,"A/file"),"cloud_id_changed_or_unavailable")
        self.assertEqual(classify_cloud(dict(obj,Hashes={}),item,"A/file"),"cloud_same_size_no_comparable_checksum")
        self.assertEqual(classify_cloud(dict(obj,Hashes={"QuickXor":"def"}),item,"A/file"),"cloud_checksum_changed")
        self.assertEqual(classify_cloud(dict(obj,IsDir=True),item,"A/file"),"cloud_object_type_conflict")
        self.assertEqual(classify_cloud(dict(obj,Name="FILE"),item,"A/file"),"cloud_name_variant_or_conflict")
