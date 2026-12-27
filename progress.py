"""Private, atomic progress snapshots and periodic terminal heartbeats."""
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

class Progress:
    def __init__(self, out, interval=15):
        self.out = out
        self.interval = interval
        self.start = self.last_change = time.monotonic()
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.state = {"phase": "starting", "status": "running", "cloud_files": 0,
                      "cloud_dirs": 0, "local_files": 0, "local_dirs": 0,
                      "local_tasks_finished": 0, "local_tasks_queued": 0,
                      "local_errors": 0}
        self.failure = None
        self.thread = threading.Thread(target=self._heartbeat, daemon=True)

    def _publish(self):
        with self.lock:
            now = time.monotonic()
            data = dict(self.state, elapsed_seconds=round(now-self.start,1),
                        seconds_since_progress=round(now-self.last_change,1),
                        updated_at=datetime.now(timezone.utc).isoformat())
            tmp = self.out/"progress.json.tmp"
            with tmp.open("w",encoding="utf-8") as f:
                json.dump(data,f,indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp,self.out/"progress.json")
            print("[audit] {phase} | {status} | elapsed {elapsed_seconds:.0f}s | "
                  "cloud {cloud_files:,} files / {cloud_dirs:,} dirs | "
                  "local {local_files:,} files / {local_dirs:,} dirs | "
                  "subtree tasks {local_tasks_finished}/{local_tasks_queued} | "
                  "errors {local_errors:,} | last progress {seconds_since_progress:.0f}s ago"
                  .format(**data),file=sys.stderr,flush=True)

    def _heartbeat(self):
        while not self.stop.wait(self.interval):
            try:
                self._publish()
            except OSError as e:
                self.failure = e
                print("[audit] Progress checkpoint write failed: "+str(e),file=sys.stderr,flush=True)
                return

    def update(self, **values):
        if self.failure:
            raise self.failure
        with self.lock:
            if any(self.state.get(k)!=v for k,v in values.items()):
                self.last_change = time.monotonic()
                self.state.update(values)

    def phase(self, name):
        self.update(phase=name)
        self._publish()

    def __enter__(self):
        self._publish()
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stop.set()
        self.thread.join()
        # Never label an interrupted or failed comparison complete.
        if exc_type:
            with self.lock:
                self.state["status"]="interrupted" if issubclass(exc_type,KeyboardInterrupt) else "failed"
        elif self.state["status"]=="running":
            with self.lock:
                self.state["status"]="finished"
        try:
            self._publish()
        except OSError:
            if not exc_type:
                raise
        return False
