"""On a real Windows machine: the DNS trap on port 53 answering real lookups and naming the program that
made them, and (as administrator, in CI) watch reading every lookup from the DNS Client log."""

import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


@unittest.skipUnless(sys.platform == "win32", "needs Windows")
class Live(unittest.TestCase):
    def test_trap_names_the_program_behind_each_lookup(self):
        # an address of this run only: an answer from another trap holding port 53 cannot pass for this one's
        sink = f"10.9.{os.getpid() % 250 + 1}.{random.randrange(1, 255)}"
        with tempfile.TemporaryDirectory() as d:
            saved = Path(d, "events.jsonl")
            trap = subprocess.Popen([sys.executable, "-m", "panoptes", "trap", "--sinkhole", sink, "--seconds", "12",
                                     "--save", str(saved), "--json"], cwd=ROOT, env=ENV, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, encoding="utf-8")
            # the trap's own bind decides (no check-then-bind race with another program taking port 53): wait until it
            # ends (port taken: skip) or answers a probe with its sinkhole address (it holds the port)
            from panoptes import wire
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.settimeout(0.5)
            deadline, ready = time.monotonic() + 15, False
            while not ready and time.monotonic() < deadline and trap.poll() is None:
                try:
                    probe.sendto(wire.query("ready.panoptes-test.invalid"), ("127.0.0.1", 53))
                    ready = bytes(map(int, sink.split("."))) in probe.recvfrom(4096)[0]
                except OSError:                                     # no answer yet (or the port refused it)
                    time.sleep(0.2)
            probe.close()
            if trap.poll() is not None:
                _, err = trap.communicate()
                if "cannot listen" in err:
                    self.skipTest(f"port 53 is taken on this machine: {err.strip()[:120]}")
                self.fail(f"the trap ended early: {err}")
            if not ready:
                trap.kill()
                trap.communicate()
                self.fail("the trap did not answer on 127.0.0.1:53 within 15 s")
            # the trailing dot: a fully qualified name, so Windows appends none of the machine's search suffixes
            r = subprocess.run(["nslookup", "beacon-test.duckdns.org.", "127.0.0.1"], capture_output=True, text=True)
            out, _ = trap.communicate(timeout=30)
            events = [json.loads(l) for l in saved.read_text(encoding="utf-8").splitlines()]
            seen = [e["name"] for e in events]
            self.assertIn(sink, r.stdout, seen)                       # this trap's sinkholed answer reached nslookup
            alerts = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
            self.assertIn("dynamic-dns", {a["rule"] for a in alerts}, seen)
            asked = [e for e in events if e["name"] == "beacon-test.duckdns.org"]
            self.assertTrue(asked)
            self.assertTrue(asked[0]["process"].lower().endswith("nslookup.exe"), asked[0])

    @unittest.skipUnless(os.environ.get("PANOPTES_ADMIN_TESTS") == "1", "set PANOPTES_ADMIN_TESTS=1 as administrator")
    def test_watch_sees_lookups_from_the_dns_client_log(self):
        subprocess.run([sys.executable, "-m", "panoptes", "enable-dns-log"], cwd=ROOT, env=ENV, check=True)
        with tempfile.TemporaryDirectory() as d:
            saved = Path(d, "events.jsonl")
            watch = subprocess.Popen([sys.executable, "-m", "panoptes", "watch", "--seconds", "25", "--save", str(saved),
                                      "--json"], cwd=ROOT, env=ENV, stdout=subprocess.PIPE, text=True, encoding="utf-8")
            time.sleep(6)
            for name in ("github.com", "pool.supportxmr.com", "test-panoptes.duckdns.org"):
                subprocess.run(["powershell", "-NoProfile", "-Command", f"Resolve-DnsName {name} -ErrorAction SilentlyContinue"],
                               capture_output=True)
            out, _ = watch.communicate(timeout=60)
            names = {json.loads(l).get("name") for l in saved.read_text(encoding="utf-8").splitlines()}
            self.assertIn("github.com", names)
            rules = {json.loads(l)["rule"] for l in out.splitlines() if l.startswith("{")}
            self.assertIn("mining-pool", rules)
            self.assertIn("dynamic-dns", rules)


if __name__ == "__main__":
    unittest.main()
