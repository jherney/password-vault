"""Tests for the browser extension's native-messaging host. Run: python3 -m unittest discover -s tests"""

import io
import json
import struct
import unittest
from pathlib import Path

import pwvault
import pwvault_host
from test_pwvault import PW, Base
from pwvault import Vault

SECRET = "JBSWY3DPEHPK3PXP"


class MatchTests(unittest.TestCase):
    def test_page_host_only_https_or_localhost(self):
        self.assertEqual(pwvault_host.page_host("https://Login.Example.com/x"), ("login.example.com", 443))
        self.assertEqual(pwvault_host.page_host("http://localhost:8000/"), ("localhost", 8000))
        for bad in ("http://example.com", "file:///etc/passwd", "chrome://settings", "", "https://"):
            self.assertIsNone(pwvault_host.page_host(bad), bad)

    def test_entry_matches_exact_host_and_port(self):
        m, page = pwvault_host.entry_matches, pwvault_host.page_host
        self.assertTrue(m("https://example.com", page("https://example.com/login")))
        self.assertTrue(m("example.com/login", page("https://www.example.com/")))
        self.assertTrue(m("http://localhost:3000", page("http://localhost:3000/")))
        for entry, url in (("https://example.com", "https://evilexample.com"),
                           ("https://example.com", "https://example.com.evil.net"),
                           ("https://example.com", "https://login.example.com"),
                           ("https://github.io", "https://attacker.github.io"),
                           ("http://localhost:3000", "http://localhost:4000/"),
                           ("https://example.com", "https://example.com:8443/"),
                           ("com", "https://example.com"), ("", "https://example.com")):
            self.assertFalse(m(entry, page(url)), (entry, url))


class HostTests(Base):
    def setUp(self):
        super().setUp()
        v = Vault.create(self.path, PW)
        self.gh = v.add_entry(v.root, "GitHub", "me", "s3cret", "https://github.com", otp=pwvault.normalize_totp(SECRET, "GitHub", "me"))
        self.other = v.add_entry(v.root, "Bank", "joe", "pw2", "https://bank.example")
        v.save()
        self.host = pwvault_host.Host(self.path)

    def ask(self, **req):
        return self.host.handle(req)

    def unlock(self):
        self.assertTrue(self.ask(type="unlock", password=PW)["ok"])

    def test_locked_refuses(self):
        r = self.ask(type="matches", url="https://github.com/login")
        self.assertFalse(r["ok"])
        self.assertIn("locked", r["error"])

    def test_wrong_password(self):
        r = self.ask(type="unlock", password="nope")
        self.assertFalse(r["ok"])
        self.assertFalse(self.ask(type="status")["unlocked"])

    def test_matches_credentials_totp(self):
        self.unlock()
        m = self.ask(type="matches", url="https://github.com/")["entries"]
        self.assertEqual([(e["title"], e["totp"]) for e in m], [("GitHub", True)])
        self.assertNotIn("password", m[0])
        eid = m[0]["id"]
        c = self.ask(type="credentials", entry=eid, url="https://github.com/login")
        self.assertEqual((c["username"], c["password"]), ("me", "s3cret"))
        t = self.ask(type="totp", entry=eid, url="https://github.com/login")
        self.assertRegex(t["code"], r"^\d{6}$")

    def test_entry_refused_for_other_site_or_http(self):
        self.unlock()
        eid = str(self.gh.uuid)
        for url in ("https://evil.example/", "http://github.com/"):
            r = self.ask(type="credentials", entry=eid, url=url)
            self.assertFalse(r["ok"], url)
            self.assertNotIn("s3cret", json.dumps(r))

    def test_lock_and_bad_requests(self):
        self.unlock()
        self.ask(type="lock")
        self.assertFalse(self.ask(type="status")["unlocked"])
        self.assertFalse(self.ask(type="nope")["ok"])
        self.assertFalse(self.ask(type=["x"])["ok"])
        self.assertFalse(self.ask(type="unlock", password=5)["ok"])

    def test_recycle_bin_entries_hidden(self):
        self.unlock()
        self.host.vault.delete_entry(next(e for e in self.host.vault.kp.entries if e.title == "GitHub"))
        self.assertEqual(self.ask(type="matches", url="https://github.com/")["entries"], [])


class SaveTests(HostTests):
    def save(self, **kw):
        return self.ask(type="save", **{"url": "https://new.example/login", "username": "ann",
                                         "password": "pw-1", **kw})

    def test_add_then_update_then_unchanged(self):
        self.unlock()
        self.assertEqual(self.save()["saved"], "added")
        self.assertEqual(self.save()["saved"], "unchanged")
        self.assertEqual(self.save(password="pw-2")["saved"], "updated")
        self.host.do_lock({})
        self.unlock()  # the saves reached the file
        e = self.ask(type="matches", url="https://new.example/")["entries"]
        self.assertEqual([(x["title"], x["username"]) for x in e], [("new.example", "ann")])
        c = self.ask(type="credentials", entry=e[0]["id"], url="https://new.example/")
        self.assertEqual(c["password"], "pw-2")
        self.assertEqual(Vault.open(self.path, PW).kp.find_entries(url="https://new.example", first=True).url,
                         "https://new.example")

    def test_refuses_locked_http_and_empty(self):
        self.assertFalse(self.save()["ok"])
        self.unlock()
        self.assertFalse(self.save(url="http://new.example/")["ok"])
        self.assertFalse(self.save(password="")["ok"])
        self.assertFalse(self.save(password=None)["ok"])

    def test_refuses_placeholders_and_control_chars(self):
        self.unlock()
        for bad in ("{ref:P@T:GitHub}", "a\x00b", "x{REF:U@T:Bank}y",
                    "{CMD:/bin/sh -c id}", "x{cmd:calc}", "{ CMD :calc}", "{CLIPBOARD}", "{clipboard-set:x}",
                    "{S:Notes}", "{C:hidden}", "{T-CONV:/x/u/}", "{T-REPLACE-RX:a:b}", "{PICKFIELD}",
                    "{PICKCHARS:Password}", "{abc}", "a{b}c", "{SECRET}", "{CMDX}", "{x:y", "{DELAY=500}x{vkey:13}",
                    "{ſ:Notes}", "{PıCKFIELD}", "{KEY}", "{ＣＭＤ:x}"):
            self.assertFalse(self.save(password=bad)["ok"], bad)
            self.assertFalse(self.save(username=bad)["ok"], bad)
        self.assertTrue(self.save(password="ok {not a ref} \ttab")["ok"])
        for fine in ("pa{ss ss}wd{1}", "{{}", "a{1}b", "{ }", "x}y{", "{=500}"):
            self.assertTrue(self.save(username=f"u-{fine}", password=fine)["ok"], fine)

    def test_file_changed_elsewhere_locks_host(self):
        self.unlock()
        other = Vault.open(self.path, PW)
        other.add_entry(other.root, "x", "y", "z")
        other.save()
        r = self.save()
        self.assertFalse(r["ok"])
        self.assertFalse(self.ask(type="status")["unlocked"])


class FramingTests(unittest.TestCase):
    def test_round_trip_and_limits(self):
        buf = io.BytesIO()
        pwvault_host.write_message(buf, {"a": 1})
        buf.seek(0)
        self.assertEqual(pwvault_host.read_message(buf), {"a": 1})
        self.assertIsNone(pwvault_host.read_message(buf))  # EOF
        self.assertIsNone(pwvault_host.read_message(io.BytesIO(struct.pack("=I", 2**30))))


if __name__ == "__main__":
    unittest.main()
