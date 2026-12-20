"""Linux component fixtures for the Q3 observer; uses only disposable namespaces."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import socket
import subprocess
import sys
import time
import unittest

import owner_isolation as guard


def serve(address, healthy, extra_listener):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            ok = self.path == "/healthz" and healthy
            self.send_response(200 if ok else 503)
            self.end_headers()
            self.wfile.write(json.dumps({"ok": ok}).encode())

        def log_message(self, *args):
            pass

    with HTTPServer((address, 0), Handler) as server:
        extra = None
        if extra_listener:
            extra = socket.socket(socket.AF_INET6)
            extra.bind(("::", 0))
            extra.listen()
        print(server.server_port, flush=True)
        try:
            server.serve_forever()
        finally:
            if extra:
                extra.close()


@contextmanager
def running(*args, **kwargs):
    with subprocess.Popen(args, **kwargs) as proc:
        try:
            yield proc
        finally:
            proc.terminate()


@contextmanager
def listener(address="127.0.0.1", healthy=True, extra_listener=False):
    with running(sys.executable, __file__, "--serve", address, str(int(healthy)),
                 str(int(extra_listener)), stdout=subprocess.PIPE, text=True) as proc:
        yield proc.pid, int(proc.stdout.readline())


class OwnerIsolationTests(unittest.TestCase):
    def setUp(self):
        # CI wraps this suite in an empty netns (even the wildcard case remains local).
        self.assertEqual({name for _, name in socket.if_nameindex()}, {"lo"})
        self.tool = self.enterContext(running("unshare", "--net", "--", "/usr/bin/sleep", "30"))
        for _ in range(100):
            if guard.snapshot(self.tool.pid) and os.path.samefile(
                    f"/proc/{self.tool.pid}/exe", "/usr/bin/sleep"):
                break
            time.sleep(.02)
        else:
            self.fail("disposable tool network namespace did not start")

    def test_distinct_namespaces_owned_loopback_and_readiness(self):
        with listener() as (pid, port):
            evidence = guard.observe(pid, self.tool.pid, port)
            self.assertNotEqual(evidence["tool_netns"], evidence["lisa_netns"])
            self.assertEqual(evidence["health_status"], 200)
            self.assertEqual([(x["address"], x["port"]) for x in evidence["listeners"]],
                             [("127.0.0.1", port)])
            self.assertGreater(evidence["listeners"][0]["inode"], 0)

    def test_shared_namespace_fails(self):
        with listener() as (pid, port), running("/usr/bin/sleep", "30") as same:
            with self.assertRaisesRegex(guard.EvidenceError, "shares"):
                guard.observe(pid, same.pid, port)

    def test_other_process_owns_port(self):
        with listener() as (_, port), listener() as (other, _):
            with self.assertRaisesRegex(guard.EvidenceError, "different process"):
                guard.observe(other, self.tool.pid, port)

    def test_wildcard_owner_or_additional_ipv6_listener_fails(self):
        for address, extra in [("0.0.0.0", False), ("127.0.0.1", True)]:
            with self.subTest(address=address), listener(address, extra_listener=extra) as (pid, port):
                with self.assertRaisesRegex(guard.EvidenceError, "not loopback-only"):
                    guard.observe(pid, self.tool.pid, port)

    def test_unready_and_missing_process_fail(self):
        with listener(healthy=False) as (pid, port):
            with self.assertRaisesRegex(guard.EvidenceError, "readiness"):
                guard.observe(pid, self.tool.pid, port)
        self.tool.terminate()
        self.tool.wait(timeout=2)
        with listener() as (pid, port), self.assertRaises(FileNotFoundError):
            guard.observe(pid, self.tool.pid, port)

    def test_port_mode_takes_a_shared_namespace_and_records_it(self):
        # Release item 36: the port path shares LISA's namespace by design.
        with listener() as (pid, port), running("/usr/bin/sleep", "30") as same:
            evidence = guard.observe(pid, same.pid, port, mode="port")
            self.assertTrue(evidence["same_netns"])
            self.assertEqual(evidence["health_status"], 200)

    def test_port_facts_need_a_refusal_by_a_known_mechanism(self):
        facts = guard.port_facts("EACCES", "landlock_port", 6)
        self.assertEqual((facts["connect_result"], facts["mechanism"], facts["landlock_abi"]),
                         ("EACCES", "landlock_port", 6))
        self.assertEqual(facts["kernel"], os.uname().release)
        self.assertEqual(guard.port_facts("EPERM", "nft", None)["mechanism"], "nft")
        # The packet filter's reset: a refusal only under nft.
        self.assertEqual(guard.port_facts("ECONNREFUSED", "nft", None)["connect_result"], "ECONNREFUSED")
        for args, why in [(("ECONNREFUSED", "landlock_port", 6), "not refused"),
                          (("connected", "nft", None), "not refused"),
                          (("EACCES", "landlock_port", 3), "ABI 4"),
                          (("EACCES", "landlock_port", None), "ABI 4"),
                          (("EACCES", "netns", None), "unknown")]:
            with self.subTest(args=args), self.assertRaisesRegex(guard.EvidenceError, why):
                guard.port_facts(*args)

    def test_unrelated_process_cannot_prove_spawner_lineage(self):
        with listener() as (pid, _), self.assertRaisesRegex(guard.EvidenceError, "ancestor"):
            guard.ancestry(self.tool.pid, pid)
        with self.assertRaisesRegex(guard.EvidenceError, "immutable"):
            guard.candidate("fixture", "latest", 1, 2, 3)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--serve"]:
        serve(sys.argv[2], bool(int(sys.argv[3])), bool(int(sys.argv[4])))
    else:
        unittest.main()
