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

    def saved(self):
        st = MemoryStore()
        st.write(json.dumps({"v": 1, "license_key": "K", "instance_id": "inst-1", "payload": SIG["payload"], "signature": SIG["signature"], "latest_seen": None, "beta": False, "beta_allowed": None}))
        return st

    def mk(self, store, product="prod_test", machine="abc-123", keys=(KEY,), clock=None):
        return Purple(product, list(keys), "1.0.0", api_base="http://127.0.0.1:9", machine_id=machine, store=store, now=clock or Clock(day("2026-12-05")), timeout=2)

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


if __name__ == "__main__":
    unittest.main()
