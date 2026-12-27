import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cloud_strategy import choose_strategy, validate_delta_tree
from reconcile import cloud_json, stream_cloud_listing, check_delta_root
from progress import Progress

def probe_for(backend="onedrive", supported=True):
    def probe(args):
        return {("version",):"rclone v1.test\n",
                ("listremotes","--long"):f"test: {backend}\n",
                ("help","backend","onedrive"):"--onedrive-delta" if supported else ""}.get(tuple(args),"")
    return probe

def item(path, directory=False, size=3, ident=None):
    return {"Path":path,"IsDir":directory,"Size":-1 if directory else size,
            "ID":ident, "Hashes":{} if directory else {"QuickXorHash":"test"}}

class StrategyTests(unittest.TestCase):
    def test_delta_auto(self):
        s=choose_strategy("test:",probe=probe_for())
        self.assertEqual(s["selected"],"delta")
        for flag in ("--fast-list","--onedrive-delta","--hash"):
            self.assertIn(flag,s["listing"])
        self.assertNotIn("--recursive",s["root_check"])
        self.assertNotIn("--onedrive-delta",s["root_check"])
        self.assertIn("ListR",s["root_check"])
    def test_old_rclone_fallback(self):
        s=choose_strategy("test:",probe=probe_for(supported=False))
        self.assertEqual(s["selected"],"walk")
        self.assertNotIn("--onedrive-delta",s["listing"])
        self.assertIn("ListR",s["listing"])
    def test_nonroot_and_non_onedrive(self):
        self.assertEqual(choose_strategy("test:some/path",probe=probe_for())["selected"],"walk")
        self.assertEqual(choose_strategy("test:",probe=probe_for("local"))["selected"],"standard")
    def test_explicit_unsupported_rejected(self):
        for remote,probe in [("test:",probe_for(supported=False)),("test:x",probe_for()),("test:",probe_for("local"))]:
            with self.assertRaises(ValueError):
                choose_strategy(remote,"delta",probe=probe)
    def test_explicit_walk_debug(self):
        s=choose_strategy("test:","walk",True,probe=probe_for())
        self.assertEqual(s["selected"],"walk")
        self.assertIn("DEBUG",s["listing"])
        self.assertNotIn("--fast-list",s["listing"])

class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.root=cloud_json([item("folder",True),item("top",ident="abc")])
        self.tree=cloud_json([item("folder",True),item("top",ident="abc"),item("folder/sub",True),item("folder/sub/file")])
    def test_valid(self):
        self.assertEqual(validate_delta_tree(self.tree,self.root)["status"],"passed")
    def test_root_mismatch(self):
        other=cloud_json([item("folder",True),item("top",size=4,ident="changed"),item("missing")])
        result=validate_delta_tree(self.tree,other)
        self.assertEqual(result["status"],"failed")
        self.assertEqual(len(result["problems"]),3)
    def test_missing_parent(self):
        self.tree.pop("folder/sub")
        self.assertEqual(validate_delta_tree(self.tree,self.root)["status"],"failed")
    def test_failed_check_no_completed_checkpoint(self):
        raw='[\n'+json.dumps(item("folder",True))+'\n]\n'
        command=[sys.executable,"-c",f"print({raw!r},end='')"]
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            def fail(items):
                raise ValueError("root check failed")
            with self.assertRaises(ValueError), Progress(p,10) as reporter:
                stream_cloud_listing(command,p,reporter,fail,"delta")
            self.assertTrue((p/"cloud-listing.partial.json").exists())
            self.assertFalse((p/"cloud-listing-complete.json").exists())
    def test_independent_root_receipt(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            raw=[item("folder",True),item("top",ident="abc")]
            def fake_run(*args,**kwargs):
                kwargs["stdout"].write(json.dumps(raw).encode())
                return type("Result",(),{"returncode":0})()
            with Progress(p,10) as reporter, patch("reconcile.subprocess.run",side_effect=fake_run):
                check_delta_root(self.tree,{"root_check":["fake"]},p,reporter)
            receipt=json.loads((p/"root-validation"/"result.json").read_text())
            self.assertEqual(receipt["status"],"passed")

if __name__=="__main__":
    unittest.main()
