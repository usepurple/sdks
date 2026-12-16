"""Shared vectors (testdata/vectors.json), offline decisions, offline activation, and live tests against a local
purple when PURPLE_FIXTURE names a fixture file. Run: python -m unittest discover -s tests"""
import datetime as dt
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import usepurple  # noqa: E402
from usepurple import MemoryStore, Purple, Reason, _ed25519, device_id_for, verify_signature  # noqa: E402

V = json.loads((Path(__file__).resolve().parents[2] / "testdata" / "vectors.json").read_text())
SIG = V["signature"]
KEY, OTHER = SIG["public_key"], SIG["other_public_key"]


def day(s):
    return dt.datetime.fromisoformat(s + "T00:00:00+00:00")


class Clock:
    def __init__(self, t): self.t = t
    def __call__(self): return self.t


class Vectors(unittest.TestCase):
    def test_signatures(self):
        self.assertTrue(verify_signature(SIG["payload"], SIG["signature"], [KEY]))
        self.assertFalse(verify_signature(SIG["payload"], SIG["signature"], [OTHER]))
        self.assertTrue(verify_signature(SIG["payload"], SIG["signature"], [OTHER, KEY]))
        self.assertFalse(verify_signature(SIG["tampered_payload"], SIG["signature"], [KEY]))

    def test_built_in_checker(self):
        # The pure-Python checker gives the same answers as the cryptography package would.
        key = usepurple._b64url(KEY)
        sig = usepurple._b64url(SIG["signature"])
        self.assertTrue(_ed25519.verify(key, SIG["payload"].encode(), sig))
        self.assertFalse(_ed25519.verify(key, SIG["tampered_payload"].encode(), sig))
        self.assertFalse(_ed25519.verify(usepurple._b64url(OTHER), SIG["payload"].encode(), sig))

    def test_device(self):
        d = V["device"]
        self.assertEqual(device_id_for(d["product_id"], d["machine_id"]), d["expected"])

    def test_config(self):
        with self.assertRaisesRegex(ValueError, "public signing key"):
            Purple("prod_test", [], "1.0.0")
        for bad in (["not-a-key"], [KEY + "AAAA"], [KEY, "not-a-key"], ["%%%"]):
            with self.assertRaisesRegex(ValueError, "isn't a purple signing key"):
                Purple("prod_test", bad, "1.0.0", store=MemoryStore())
        for base in ("https://example.com/v1", "https://example.com/v1/", "https://example.com/", "https://example.com"):
            self.assertEqual(Purple("prod_test", [KEY], "1.0.0", api_base=base, store=MemoryStore()).api_base, "https://example.com")

    def saved(self):
        st = MemoryStore()
        st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": SIG["payload"], "signature": SIG["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        return st

    def mk(self, store, product="prod_test", machine="abc-123", keys=(KEY,), clock=None):
        return Purple(product, list(keys), "1.0.0", api_base="http://127.0.0.1:9", machine_id=machine, store=store, now=clock or Clock(day("2026-12-05")), timeout=2)

    def test_features(self):
        f = V["features"]
        st = MemoryStore()
        st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        p = self.mk(st, keys=(f["public_key"],))
        self.assertEqual(p.features(), f["has"])
        for c in f["has"]:
            self.assertTrue(p.has_feature(c))
        for c in f["has_not"]:
            self.assertFalse(p.has_feature(c))
        self.assertFalse(self.mk(st, product="prod_other", keys=(f["public_key"],)).has_feature(f["has"][0]))

    def test_feature_checks_need_their_nonce(self):
        v = V["nonce"]
        f = V["features"]
        self.assertTrue(verify_signature(v["payload"], v["signature"], [v["public_key"]]))
        keys = [v["public_key"], f["public_key"]]
        signer = None
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
            signer = Ed25519PrivateKey.generate()
            raw = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            keys.append(__import__("base64").b64encode(raw).decode())
        except ImportError:
            pass

        def mk(reply):
            st = MemoryStore()
            st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
            p = Purple("prod_test", keys, "1.0.0", machine_id="abc-123", store=st, now=Clock(day("2026-12-05")), integrity_check=False, vm_check=False)
            calls = []

            def request(method, url, body=None):
                calls.append((url, body))
                return reply(body)
            p._request = request
            return p, calls

        replayed, calls = mk(lambda body: (200, {"valid": True, "purple": {"payload": v["payload"], "signature": v["signature"]}}))
        self.assertFalse(replayed.check_feature(v["feature"]))
        self.assertTrue(calls[0][0].endswith("/v1/licenses/validate"))
        self.assertEqual(calls[0][1]["feature"], v["feature"])
        self.assertEqual(calls[0][1]["count_launch"], "false")
        self.assertRegex(calls[0][1]["nonce"], r"^[A-Za-z0-9_-]{16,64}$")
        down, _ = mk(lambda body: None)
        self.assertTrue(down.check_feature(v["feature"]))
        self.assertFalse(down.check_feature(v["missing_feature"]))
        gone, _ = mk(lambda body: (404, {"valid": False, "error": "Key not found.", "error_code": "not_found"}))
        self.assertFalse(gone.check_feature(v["feature"]))
        if signer is not None:
            import base64

            def echo(body):
                payload = base64.urlsafe_b64encode(json.dumps({**v["license"], "nonce": body["nonce"]}).encode()).decode().rstrip("=")
                sig = base64.urlsafe_b64encode(signer.sign(payload.encode())).decode().rstrip("=")
                return (200, {"valid": True, "purple": {"payload": payload, "signature": sig}})
            live, calls = mk(echo)
            self.assertTrue(live.check_feature(v["feature"]))
            self.assertFalse(live.check_feature(v["missing_feature"]))
            self.assertNotEqual(calls[0][1]["nonce"], calls[1][1]["nonce"])

    def test_verify(self):
        f = V["features"]
        st = MemoryStore()
        st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        clock = Clock(dt.datetime.fromisoformat("2026-12-01T13:00:00+00:00"))
        p = Purple("prod_test", [f["public_key"]], "1.0.0", machine_id="abc-123", store=st, now=clock, integrity_check=False, vm_check=False)
        calls = []
        p._request = lambda method, url, body=None: calls.append(body)
        self.assertTrue(p.verify())
        self.assertTrue(p.verify(f["has"][0]))
        self.assertFalse(p.verify(f["has_not"][0]))
        self.assertEqual(calls, [])
        clock.t = day("2026-12-05")
        self.assertTrue(p.verify())
        import time
        for _ in range(50):
            if calls:
                break
            time.sleep(0.01)
        time.sleep(0.05)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["count_launch"], "false")
        p.verify()
        time.sleep(0.05)
        self.assertEqual(len(calls), 1)
        saved = json.loads(st.read())
        saved["payload"] = SIG["tampered_payload"]
        st.write(json.dumps(saved))
        self.assertFalse(p.verify())

    def test_checkpoints(self):
        c = V["checkpoints"]
        for k in c["cases"]:
            self.assertEqual(usepurple.is_strict_checkpoint(c["productId"], k["version"], k["seed"], k["name"]), k["strict"], k)
        f = V["features"]
        st = MemoryStore()
        st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": f["payload"], "signature": f["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        clock = Clock(dt.datetime.fromisoformat("2026-12-01T13:00:00+00:00"))
        p = Purple("prod_test", [f["public_key"]], "2.4.1", machine_id="abc-123", store=st, now=clock, vm_check=False, anti_debug=sys.gettrace() is None)
        p._request = lambda method, url, body=None: None
        self.assertTrue(p.checkpoint("save"))
        self.assertTrue(p.checkpoint("render", f["has"][0]))
        self.assertFalse(p.checkpoint("render", f["has_not"][0]))
        self.assertFalse(p.checkpoint(""))
        empty = Purple("prod_test", [f["public_key"]], "2.4.1", machine_id="abc-123", store=MemoryStore(), vm_check=False)
        self.assertFalse(empty.checkpoint("save"))
        if sys.gettrace() is None:
            self.assertFalse(usepurple.debugger_attached())

    def test_code_file_in_report(self):
        import hashlib
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False) as t:
            t.write(b"the app's code")
        try:
            r = json.loads(usepurple.integrity_report(None, t.name))
            self.assertEqual(r["code"], hashlib.sha256(b"the app's code").hexdigest())
            self.assertNotIn("code", json.loads(usepurple.integrity_report(None, None)))
        finally:
            os.unlink(t.name)

    def test_vm_classify(self):
        for c in V["vm"]["cases"]:
            self.assertEqual(usepurple.vm_classify(c["vendor"], c["product"], c["hypervisor"]), c["vm"], c)
        self.assertEqual(Reason("vm_limit"), Reason.VM_LIMIT)

    def test_versions(self):
        for c in V["versions"]["cases"]:
            self.assertEqual(usepurple.compare_versions(c["a"], c["b"]), c["result"], c)

    def test_installed_version_is_never_offered(self):
        p = self.mk(MemoryStore())
        for v, offered in [("1.0.0", False), ("1.0", False), ("v1.0.0", False), ("0.9.9", False), ("1.0.0-beta.1", False), ("1.0.1", True)]:
            reply = {"update_available": True, "channel": "stable", "beta_allowed": False,
                     "latest": {"version": v, "channel": "stable", "released_at": "2026-12-01T00:00:00Z", "install": "in_app", "file": None},
                     "blocked": {"version": v, "reason": "renew", "message": "Renew to get it."}}
            p._request = lambda method, url, body=None, reply=reply: (200, reply)
            u = p.check_for_updates(platform="linux", arch="x64")
            self.assertEqual(u.available, offered, v)
            self.assertEqual(u.update is not None, offered, v)
            self.assertEqual(u.blocked is not None, offered, v)

    def test_usage(self):
        u = V["usage"]
        st = MemoryStore()
        st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": u["payload"], "signature": u["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        p = self.mk(st, keys=(u["public_key"],))
        got = p.usage()
        self.assertEqual((got.limit, got.used, got.left), (u["limit"], u["used"], u["left"]))
        self.assertEqual(got.resets_at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), u["resets_at"])
        r = p.record_usage(2)
        self.assertFalse(r.ok)
        self.assertEqual(r.error_code, "unreachable")
        with self.assertRaises(ValueError):
            p.record_usage(0)

    def test_bundle(self):
        b = V["bundle"]
        st = MemoryStore()
        st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": b["payload"], "signature": b["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        p = self.mk(st, keys=(b["public_key"],))
        self.assertTrue(p.status().valid)
        got = p.bundle()
        self.assertEqual((got.id, got.name, got.tier_id, got.tier), (b["id"], b["name"], b["tier_id"], b["tier"]))
        u = V["usage"]
        st2 = MemoryStore()
        st2.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": u["payload"], "signature": u["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        self.assertIsNone(self.mk(st2, keys=(u["public_key"],)).bundle())

    def test_offline_decisions(self):
        clock = Clock(day("2026-12-05"))
        p = self.mk(self.saved(), clock=clock)
        s = p.status()
        self.assertTrue(s.valid and s.offline, s.reason)
        self.assertEqual((s.license.tier, s.license.activation_limit, s.license.activation_usage), ("Standard", 2, 1))
        s = p.check()
        self.assertTrue(s.valid and s.offline, s.reason)
        clock.t = day("2026-12-16")
        self.assertEqual(p.status().reason, Reason.OFFLINE_TOO_LONG)
        clock.t = day("2026-12-05")
        self.assertEqual(p.status().reason, Reason.CLOCK_CHANGED)
        self.assertEqual(self.mk(self.saved(), machine="other-mac").status().reason, Reason.WRONG_DEVICE)
        self.assertEqual(self.mk(self.saved(), product="prod_other").status().reason, Reason.WRONG_PRODUCT)
        self.assertEqual(self.mk(self.saved(), keys=(OTHER,)).status().reason, Reason.BAD_SIGNATURE)
        p = self.mk(self.saved())
        p.forget()
        self.assertEqual(p.status().reason, "no_license")

    def test_refusals_and_update_check(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.skipTest("needs cryptography")
        import base64
        priv = Ed25519PrivateKey.generate()
        pub = base64.b64encode(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

        def signed(**changes):
            payload = base64.urlsafe_b64encode(json.dumps({**V["license"], **changes}).encode()).decode().rstrip("=")
            sig = base64.urlsafe_b64encode(priv.sign(payload.encode())).decode().rstrip("=")
            return {"payload": payload, "signature": sig}

        good = signed()
        for code, kept in (("unavailable", False), ("tampered", True), ("expired", True), ("disabled", True), ("wrong_version", True), ("no_launches", True), ("vm_limit", True)):
            st = MemoryStore()
            st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": good["payload"], "signature": good["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
            p = self.mk(st, keys=(pub,))
            reply = {"valid": False, "error": "No.", "error_code": code,
                     "purple": signed(valid=False, error_code=code, instance_id=None, valid_until="2026-12-05T00:00:00.000Z")}
            p._request = lambda method, url, body=None, reply=reply: (400, reply)
            self.assertFalse(p.check().valid, code)
            self.assertEqual(json.loads(st.read())["payload"] == good["payload"], not kept, code)
            self.assertEqual(p.status().valid, not kept, code)

        calls = []

        def request(method, url, body=None):
            calls.append((method, url, body))
            return 200, {"update_available": False, "latest": None, "channel": "stable", "beta_allowed": False}

        p = self.mk(self.saved())
        p._request = request
        p.check_for_updates()
        self.assertEqual(len(calls), 1)
        method, url, body = calls[0]
        self.assertEqual(method, "POST")
        self.assertNotIn("?", url)
        self.assertEqual(body["license_key"], "K")

    def test_offline_activation(self):
        p = Purple("prod_test", [KEY], "1.0.0", api_base="http://127.0.0.1:9", machine_id="abc-123", store=MemoryStore(), now=Clock(day("2026-12-05")), device_name='Lab "PC"')
        req = json.loads(p.offline_request())
        self.assertEqual((req["format"], req["fingerprint"], req["instance_name"], req["created_at"]), ("purple-activation-request", p.device_id(), 'Lab "PC"', "2026-12-05T00:00:00.000Z"))
        self.assertEqual(p.import_license_file("hello").reason, Reason.BAD_SIGNATURE)
        f = lambda payload: json.dumps({"format": "purple-license", "v": 1, "license_key": "K", "instance_id": "inst-1", "payload": payload, "signature": SIG["signature"]})
        self.assertEqual(p.import_license_file(f(SIG["tampered_payload"])).reason, Reason.BAD_SIGNATURE)
        self.assertEqual(p.status().reason, Reason.NO_LICENSE)
        other = Purple("prod_test", [KEY], "1.0.0", api_base="http://127.0.0.1:9", machine_id="other-mac", store=MemoryStore(), now=Clock(day("2026-12-05")))
        self.assertEqual(other.import_license_file(f(SIG["payload"])).reason, Reason.WRONG_DEVICE)
        s = p.import_license_file(f(SIG["payload"]))
        self.assertTrue(s.valid and s.license_key == "K", s.reason)
        self.assertTrue(p.status().valid)

    def test_times(self):
        t = usepurple._parse_time("2026-12-15T12:00:00.000Z")
        self.assertEqual(t, 1797336000000)
        self.assertEqual(usepurple._format_time(t), "2026-12-15T12:00:00.000Z")
        self.assertEqual(usepurple._parse_time("2026-12-15T12:00:00.5Z"), t + 500)
        self.assertEqual(usepurple._parse_time("2026-12-15T14:00:00+02:00"), t)


@unittest.skipUnless(os.environ.get("PURPLE_FIXTURE"), "set PURPLE_FIXTURE to run against a local purple")
class Live(unittest.TestCase):
    def test_live(self):
        f = json.loads(Path(os.environ["PURPLE_FIXTURE"]).read_text())
        mk = lambda machine, store=None: Purple(f["productId"], [f["publicKey"]], "1.0.0", api_base=f["api"], machine_id=machine, store=store or MemoryStore(), device_name="Test Mac")
        store = MemoryStore()
        p = mk("py-a", store)
        self.assertEqual(p.status().reason, Reason.NO_LICENSE)
        r = p.activate("PRPL-NOPE-NOPE-NOPE")
        self.assertEqual((r.valid, r.reason, r.error_code), (False, Reason.NO_LICENSE, "key_not_found"))
        self.assertEqual(p.activate(f["otherKey"]).reason, Reason.NO_LICENSE)
        r = p.activate(f["keys"][0])
        self.assertTrue(r.valid and not r.offline, (r.reason, r.message))
        self.assertEqual(r.license.device, p.device_id())
        self.assertTrue(p.status().valid and p.check().valid)
        again = mk("py-a").activate(f["keys"][0])
        self.assertEqual(again.license.instance_id, r.license.instance_id)
        self.assertTrue(mk("py-b").activate(f["keys"][0]).valid)
        c = mk("py-c").activate(f["keys"][0])
        self.assertEqual((c.valid, c.reason, c.error_code), (False, Reason.ACTIVATION_LIMIT, "activation_limit"))
        p.activate("PRPL-NOPE-NOPE-NOPE")
        self.assertTrue(p.status().valid, "a wrong key later doesn't sign the person out")
        down = Purple(f["productId"], [f["publicKey"]], "1.0.0", api_base="http://127.0.0.1:9", machine_id="py-a", store=store, timeout=2)
        self.assertTrue(down.check().valid and down.check().offline)
        s2 = MemoryStore()
        q = mk("py-d", s2)
        self.assertTrue(q.activate(f["keys"][1]).valid)
        saved = json.loads(s2.read()); saved["instance_id"] = "gone"; s2.write(json.dumps(saved))
        r = q.check()
        self.assertEqual((r.valid, r.reason, r.error_code), (False, Reason.NOT_ACTIVATED, "instance_not_found"))
        d = mk("py-e")
        self.assertTrue(d.activate(f["keys"][2]).valid)
        self.assertTrue(d.deactivate().ok)
        self.assertEqual(d.status().reason, Reason.NO_LICENSE)
        u = p.check_for_updates(beta=False, platform="linux", arch="x64")
        self.assertIsNone(u.error)
        self.assertEqual(u.update.version, "2.0.0")
        self.assertEqual(p.beta_allowed, u.beta_allowed)
        t1 = mk("py-trial").start_trial()
        self.assertTrue(t1.valid and t1.license.trial, (t1.reason, t1.message))
        self.assertEqual(t1.license.expires_at, mk("py-trial").start_trial().license.expires_at)




class Business(unittest.TestCase):
    """Business deployment: the key IT sets, and proxies."""

    def setUp(self):
        self.old = {k: os.environ.get(k) for k in ("PURPLE_LICENSE_KEY", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy")}
        os.environ.pop("PURPLE_LICENSE_KEY", None)

    def tearDown(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_places(self):
        import tempfile
        from usepurple import managed_license_key
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(managed_license_key("prod_b", state_dir=d))
            Path(d, "prod_b.license-key").write_text("  GOOD-FILE-1234\n")
            self.assertEqual(managed_license_key("prod_b", state_dir=d), "GOOD-FILE-1234")
            os.environ["PURPLE_LICENSE_KEY"] = "GOOD-ENV-5678"
            self.assertEqual(managed_license_key("prod_b", state_dir=d), "GOOD-ENV-5678")
            os.environ["PURPLE_LICENSE_KEY"] = "not a key"
            self.assertEqual(managed_license_key("prod_b", state_dir=d), "GOOD-FILE-1234")

    def test_activates_silently_through_a_proxy(self):
        import http.server
        import threading as th
        import urllib.parse as up
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            self.skipTest("needs the cryptography package to sign test replies")
        import base64 as b64
        priv = Ed25519PrivateKey.generate()
        pub = b64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        seen = []

        def block(lic):
            payload = b64.urlsafe_b64encode(json.dumps(lic).encode()).decode().rstrip("=")
            return {"payload": payload, "signature": b64.urlsafe_b64encode(priv.sign(payload.encode())).decode().rstrip("=")}

        class Proxy(http.server.BaseHTTPRequestHandler):
            # A forwarding proxy that answers for purple itself: the request line has the full address.
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((up.urlsplit(self.path).path, body.get("license_key")))
                now = dt.datetime.now(dt.timezone.utc)
                good = str(body.get("license_key", "")).startswith("GOOD-")
                lic = {"product_id": "prod_b", "status": "active", "valid": good, "instance_id": "inst_1" if good else None, "device": body.get("fingerprint") if good else None,
                       "checked_at": now.isoformat().replace("+00:00", "Z"), "valid_until": (now + dt.timedelta(days=14)).isoformat().replace("+00:00", "Z"), "launch_limit": None}
                out = {"activated": good, "valid": good, "instance": {"id": "inst_1"}, "purple": block(lic)} if good else {"activated": False, "error": "license_key not found.", "error_code": "key_not_found"}
                data = json.dumps(out).encode()
                self.send_response(200 if good else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Proxy)
        th.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            px = f"http://127.0.0.1:{srv.server_port}"
            os.environ["PURPLE_LICENSE_KEY"] = "GOOD-AAAA-1111"
            # purple's address doesn't exist: only the proxy can answer.
            p = Purple("prod_b", [pub], "1.0.0", api_base="http://purple.invalid", machine_id="pc-1", store=MemoryStore(), proxy=px, timeout=5)
            s = p.check()
            self.assertTrue(s.valid, (s.reason, s.message))
            self.assertEqual(s.license_key, "GOOD-AAAA-1111")
            self.assertEqual(seen[0], ("/v1/licenses/activate", "GOOD-AAAA-1111"))
            os.environ["PURPLE_LICENSE_KEY"] = "NOPE-BBBB-2222"
            s = p.check()
            self.assertTrue(s.valid and s.license_key == "GOOD-AAAA-1111", "the key the app has carries on")
            self.assertEqual(p.status().license_key, "GOOD-AAAA-1111", "a wrong managed key doesn't sign anyone out")
            off = Purple("prod_b", [pub], "1.0.0", api_base="http://purple.invalid", machine_id="pc-2", store=MemoryStore(), proxy=px, managed_key=False)
            self.assertEqual(off.check().reason, Reason.NO_LICENSE)
        finally:
            srv.shutdown()


class ProtectedContent(unittest.TestCase):
    """The shared vector, with the built-in ChaCha20-Poly1305 and (when installed) the cryptography package."""

    def setUp(self):
        self.v = json.loads((Path(__file__).resolve().parents[2] / "testdata" / "protected.json").read_text("utf-8"))

    def test_opens_vector(self):
        self.assertEqual(usepurple.open_sealed(self.v["device_secret"], self.v["instance_id"], self.v["sealed"]), self.v["plaintext"])

    def test_pure_python(self):
        import builtins
        real = builtins.__import__
        def no_crypto(name, *a, **k):
            if name.startswith("cryptography"):
                raise ImportError(name)
            return real(name, *a, **k)
        builtins.__import__ = no_crypto
        try:
            self.assertEqual(usepurple.open_sealed(self.v["device_secret"], self.v["instance_id"], self.v["sealed"]), self.v["plaintext"])
            with self.assertRaises(ValueError):
                usepurple.open_sealed(self.v["device_secret"], "another-instance", self.v["sealed"])
        finally:
            builtins.__import__ = real

    def test_refuses_other_instance(self):
        with self.assertRaises(ValueError):
            usepurple.open_sealed(self.v["device_secret"], "another-instance", self.v["sealed"])


if __name__ == "__main__":
    unittest.main()
