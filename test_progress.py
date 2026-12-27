import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import threading
import unittest
from contextlib import redirect_stderr
from progress import Progress
from reconcile import stream_cloud_listing, load_cloud_checkpoint, local_checkpoint_writer, scan_bounded

class CheckpointTests(unittest.TestCase):
    def make_command(self,content,code=0):
        return [sys.executable,"-c",f"import sys; sys.stdout.write({content!r});sys.stdout.flush();sys.exit({code})"]
    def test_good_listing(self):
        raw='[\n{"Path":"a","Size":2,"IsDir":false},\n{"Path":"d","IsDir":true,"Size":-1}\n]\n'
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            with Progress(p,.02) as reporter:
                items=stream_cloud_listing(self.make_command(raw),p,reporter)
            self.assertEqual(set(items),{"a","d"})
            self.assertEqual((p/"cloud-listing.json").read_text(),raw)
            self.assertFalse((p/"cloud-listing.partial.json").exists())
            receipt=json.loads((p/"cloud-listing-complete.json").read_text())
            self.assertEqual(receipt["sha256"],hashlib.sha256(raw.encode()).hexdigest())
            self.assertEqual(load_cloud_checkpoint(p/"cloud-listing.json"),items)
            self.assertEqual(json.loads((p/"progress.json").read_text())["cloud_files"],1)
            (p/"cloud-listing.json").write_text(raw+" ")
            with self.assertRaises(ValueError):load_cloud_checkpoint(p/"cloud-listing.json")
    def test_nonzero_exit_even_with_valid_array(self):
        raw='[\n{"Path":"a","Size":0,"IsDir":false}\n]\n'
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            with self.assertRaises(RuntimeError):
                with Progress(p,.02) as reporter:
                    stream_cloud_listing(self.make_command(raw,3),p,reporter)
            self.assertTrue((p/"cloud-listing.partial.json").exists())
            self.assertFalse((p/"cloud-listing-complete.json").exists())
            self.assertFalse((p/"cloud-listing.json").exists())
            self.assertEqual(json.loads((p/"progress.json").read_text())["status"],"failed")
            with self.assertRaises(ValueError):load_cloud_checkpoint(p/"cloud-listing.partial.json")
    def test_truncated_success_rejected(self):
        raw='[\n{"Path":"a","Size":0,"IsDir":false}\n'
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            with self.assertRaises(ValueError):
                with Progress(p,.02) as reporter:
                    stream_cloud_listing(self.make_command(raw),p,reporter)
            self.assertTrue((p/"cloud-listing.partial.json").exists())
            self.assertFalse((p/"cloud-listing-complete.json").exists())
    def test_idle_heartbeat(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            with redirect_stderr(io.StringIO()) as captured:
                with Progress(p,.03) as reporter:
                    reporter.phase("cloud_listing")
                    time.sleep(.12)
                    snap=json.loads((p/"progress.json").read_text())
                    self.assertGreaterEqual(snap["seconds_since_progress"],.02)
                    self.assertEqual(snap["phase"],"cloud_listing")
            self.assertGreaterEqual(captured.getvalue().count("[audit]"),4)
    def test_partial_visible_before_listing_finishes(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)
            first='[\n{"Path":"a","Size":0,"IsDir":false},\n'
            last='{"Path":"b","Size":1,"IsDir":false}\n]\n'
            script=f"import sys,time; sys.stdout.write({first!r});sys.stdout.flush();time.sleep(1);sys.stdout.write({last!r});sys.stdout.flush()"
            cmd=[sys.executable,"-u","-c",script]
            faults=[]
            def observe():
                end=time.monotonic()+.8
                while time.monotonic()<end:
                    try:
                        data=json.loads((p/"progress.json").read_text())
                        if data["cloud_files"]==1 and (p/"cloud-listing.partial.json").exists() and not (p/"cloud-listing-complete.json").exists():
                            return
                    except (OSError,ValueError):
                        pass
                    time.sleep(.02)
                faults.append("No partial record/heartbeat before completion")
            with Progress(p,.05) as reporter:
                thread=threading.Thread(target=observe)
                thread.start()
                items=stream_cloud_listing(cmd,p,reporter)
                thread.join()
            self.assertFalse(faults)
            self.assertEqual(len(items),2)

    def test_subtree_checkpoints(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);root=p/"source";root.mkdir()
            (root/"a").mkdir();(root/"a"/"f").write_text("x")
            out=p/"out";out.mkdir()
            with Progress(out,.02) as reporter:
                with (out/"local-checkpoints.jsonl").open("x") as stream:
                    items,errors,ignored=scan_bounded(root,checkpoint=local_checkpoint_writer(stream),progress=reporter)
            records=[json.loads(x) for x in (out/"local-checkpoints.jsonl").read_text().splitlines()]
            self.assertEqual(len(records),2)
            self.assertEqual(set(items),{"a","a/f"})
            self.assertEqual(set().union(*(set(x["result"][0]) for x in records)),set(items))
            self.assertEqual(json.loads((out/"progress.json").read_text())["local_files"],1)

if __name__=="__main__":
    unittest.main()
