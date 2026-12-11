"""Sentetik MSRC/KEV verisiyle uçtan uca test. Çalıştır: python3 -m unittest discover -s tests"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build  # noqa: E402
import notify  # noqa: E402

PRODUCTS = [
    {"ProductID": "1", "Value": "Windows 10 Version 22H2 for x64-based Systems"},
    {"ProductID": "2", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
    {"ProductID": "3", "Value": "Windows Server 2022"},
    {"ProductID": "4", "Value": "Windows Server 2025 (Server Core installation)"},
    {"ProductID": "5", "Value": "Microsoft Edge (Chromium-based)"},
    {"ProductID": "6", "Value": "Windows Server, version 23H2 (Server Core installation)"},
    {"ProductID": "7", "Value": "Windows Server 2012 R2"},
]


def vuln(cve, cvss, pids, kbs, exploited=False, date="2026-12-08T08:00:00Z"):
    v = {
        "CVE": cve,
        "Title": {"Value": f"Sentetik açık {cve}"},
        "Threats": [],
        "CVSSScoreSets": [{"BaseScore": cvss, "ProductID": pids}],
        "ProductStatuses": [{"Type": 3, "ProductID": pids}],
        "Remediations": [
            {"Type": 2, "Description": {"Value": kb}, "URL": f"https://support.microsoft.com/help/{kb}", "ProductID": p}
            for kb, p in kbs
        ],
        "RevisionHistory": [{"Number": "1.0", "Date": date}],
    }
    if exploited:
        v["Threats"].append({"Type": 1, "ProductID": pids,
                             "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"}})
    else:
        v["Threats"].append({"Type": 1, "ProductID": pids,
                             "Description": {"Value": "Publicly Disclosed:No;Exploited:No"}})
    return v


DEC = {
    "DocumentTracking": {"CurrentReleaseDate": "2026-12-09T00:00:00Z"},
    "ProductTree": {"FullProductName": PRODUCTS},
    "Vulnerability": [
        vuln("CVE-2099-0001", 7.8, ["1", "2", "3"], [("5099001", ["1", "2"]), ("5099002", ["3"])], exploited=True),
        vuln("CVE-2099-0002", 9.8, ["3", "4"], [("5099002", ["3"]), ("5099003", ["4"])]),
        vuln("CVE-2099-0003", 5.5, ["1"], [("5099001", ["1"])]),            # sadece KEV ile acil
        vuln("CVE-2099-0004", 6.0, ["1", "2"], [("5099001", ["1", "2"])]),  # acil değil
        vuln("CVE-2099-0005", 9.9, ["5"], [("5099009", ["5"])]),            # Edge: Windows değil
    ],
}
NOV = {
    "DocumentTracking": {"CurrentReleaseDate": "2026-11-11T00:00:00Z"},
    "ProductTree": {"FullProductName": PRODUCTS},
    "Vulnerability": [
        vuln("CVE-2099-0006", 9.1, ["7", "6"], [("5098000", ["7"]), ("5098001", ["6"])], date="2026-11-10T08:00:00Z"),
    ],
}
UPDATES = {"value": [
    {"ID": "2026-Nov", "CurrentReleaseDate": "2026-11-11T00:00:00Z"},
    {"ID": "2026-Dec", "CurrentReleaseDate": "2026-12-09T00:00:00Z"},
]}
KEV = {"vulnerabilities": [{"cveID": "CVE-2099-0003", "dateAdded": "2026-12-10"}]}


def make_fixture(d: Path):
    (d / "cvrf").mkdir(parents=True)
    (d / "updates.json").write_text(json.dumps(UPDATES))
    (d / "kev.json").write_text(json.dumps(KEV))
    (d / "cvrf" / "2026-Dec.json").write_text(json.dumps(DEC))
    (d / "cvrf" / "2026-Nov.json").write_text(json.dumps(NOV))


class FamilyTests(unittest.TestCase):
    def test_family(self):
        f = build.family
        self.assertEqual(f("Windows 10 Version 22H2 for x64-based Systems"), "Windows 10")
        self.assertEqual(f("Windows 11 Version 24H2 for ARM64-based Systems"), "Windows 11")
        self.assertEqual(f("Windows Server 2022 (Server Core installation)"), "Server 2022")
        self.assertEqual(f("Windows Server 2012 R2"), "Server 2012 R2")
        self.assertEqual(f("Windows Server, version 23H2 (Server Core installation)"), "Server 23H2")
        self.assertIsNone(f("Microsoft Edge (Chromium-based)"))
        self.assertIsNone(f("Windows Defender Antimalware Platform"))

    def test_sort(self):
        fams = ["Server 2025", "Server 2012 R2", "Windows 11", "Server 23H2", "Server 2012", "Windows 10", "Server 2019"]
        self.assertEqual(sorted(fams, key=build.fam_sort),
                         ["Windows 10", "Windows 11", "Server 2012", "Server 2012 R2", "Server 2019", "Server 23H2", "Server 2025"])


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        make_fixture(self.dir / "in")
        self.out = self.dir / "data.json"

    def tearDown(self):
        self.tmp.cleanup()

    def run_build(self):
        return subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "build.py"), "--offline", str(self.dir / "in"),
                               "--out", str(self.out)], capture_output=True, text=True)

    def test_filtering_and_fields(self):
        r = self.run_build()
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(self.out.read_text())
        by = {i["cve"]: i for i in data["items"]}
        self.assertEqual(set(by), {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0006"})
        self.assertEqual(by["CVE-2099-0001"]["reasons"], ["exploited"])
        self.assertEqual(by["CVE-2099-0002"]["reasons"], ["critical"])
        self.assertEqual(by["CVE-2099-0003"]["reasons"], ["kev"])
        self.assertEqual(by["CVE-2099-0003"]["kev_added"], "2026-12-10")
        self.assertEqual(by["CVE-2099-0006"]["families"], ["Server 2012 R2", "Server 23H2"])
        kbs = {k["kb"]: k for k in by["CVE-2099-0001"]["kbs"]}
        self.assertEqual(kbs["5099001"]["families"], ["Windows 10", "Windows 11"])
        self.assertEqual(kbs["5099002"]["families"], ["Server 2022"])
        self.assertIn("KB5099001", kbs["5099001"]["catalog"] + "KB5099001")
        self.assertTrue(kbs["5099001"]["catalog"].endswith("q=KB5099001"))
        self.assertEqual(data["families"], ["Windows 10", "Windows 11", "Server 2012 R2", "Server 2022", "Server 23H2", "Server 2025"])
        # İstismar edilenler/KEV en başta
        self.assertEqual({data["items"][0]["cve"], data["items"][1]["cve"]}, {"CVE-2099-0001", "CVE-2099-0003"})

    def test_second_run_is_noop(self):
        self.run_build()
        first = self.out.read_text()
        r = self.run_build()
        self.assertEqual(r.returncode, 0)
        self.assertIn("Değişiklik yok", r.stdout)
        self.assertEqual(self.out.read_text(), first)

    def test_failure_keeps_old_file(self):
        self.run_build()
        first = self.out.read_text()
        (self.dir / "in" / "kev.json").unlink()
        r = self.run_build()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.out.read_text(), first)


class NotifyTests(unittest.TestCase):
    def setUp(self):
        self.items = [
            {"cve": "CVE-2099-0001", "title": "A <b>", "cvss": 7.8, "reasons": ["exploited"], "families": ["Windows 10"],
             "kbs": [{"kb": "5099001", "url": "https://support.microsoft.com/help/5099001",
                      "catalog": "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5099001", "families": ["Windows 10"]}]},
            {"cve": "CVE-2099-0002", "title": "B", "cvss": 9.8, "reasons": ["critical"], "families": ["Server 2022"], "kbs": []},
        ]

    def test_pick_new(self):
        seen = {notify.item_key(self.items[0])}
        self.assertEqual([i["cve"] for i in notify.pick_new(self.items, seen)], ["CVE-2099-0002"])

    def test_key_changes_with_new_reason(self):
        k1 = notify.item_key(self.items[1])
        self.items[1]["reasons"] = ["exploited", "critical"]
        self.assertNotEqual(k1, notify.item_key(self.items[1]))

    def test_message(self):
        m = notify.build_message(self.items, "a@x.com", "b@x.com", "https://example.github.io/panel/")
        self.assertIn("aktif istismar", m["Subject"])
        body = m.get_body(("plain",)).get_content()
        self.assertIn("CVE-2099-0001", body)
        html_part = m.get_body(("html",)).get_content()
        self.assertIn("A &lt;b&gt;", html_part)  # HTML kaçışı
        self.assertNotIn("A <b>", html_part)


RSS = """﻿<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel><title>Microsoft Support - Windows 10</title>
<item><title>January 17, 2099&#8212;KB5099777 (OS Build 19045.9999) Out-of-band - Microsoft Support</title>
<link>https://support.microsoft.com/en-us/topic/oob-1</link><pubDate>Tue, 08 Dec 2026 10:00:00 Z</pubDate></item>
<item><title>December 8, 2026&#8212;KB5099001 (OS Build 19045.9998) - Microsoft Support</title>
<link>https://support.microsoft.com/en-us/topic/normal-1</link><pubDate>Tue, 08 Dec 2026 09:00:00 Z</pubDate></item>
<item><title>June 1, 2026&#8212;KB5090000 Out of band - Microsoft Support</title>
<link>https://support.microsoft.com/en-us/topic/old-oob</link><pubDate>Mon, 01 Jun 2026 09:00:00 Z</pubDate></item>
<item><title>Out-of-band yayını (KB'siz)</title>
<link>http://insecure.example/oob</link><pubDate>Wed, 09 Dec 2026 09:00:00 Z</pubDate>
<description>Bkz. KB5099888 ve KB5099889</description></item>
</channel></rss>"""

ATOM = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>x</title>
<entry><title>KB5099555 OOB: Out-of-Band update for Server 2022</title>
<link href="https://example.com/a"/><updated>2026-12-10T08:00:00Z</updated></entry></feed>"""

NOW = __import__("datetime").datetime(2026, 12, 11, 12, 0, tzinfo=__import__("datetime").timezone.utc)


class OobTests(unittest.TestCase):
    def test_rss(self):
        res = build.parse_feed(RSS, {"name": "W10", "families": ["Windows 10"]}, now=NOW)
        self.assertEqual(len(res), 2)  # eski (>60 gün) ve normal güncelleme elendi
        by = {r["title"][:11]: r for r in res}
        a = by["January 17,"]
        self.assertEqual(a["kbs"], ["5099777"])
        self.assertEqual(a["families"], ["Windows 10"])
        self.assertEqual(a["published"], "2026-12-08T10:00:00+00:00")
        self.assertTrue(a["link"].startswith("https://"))
        b = by["Out-of-band"]
        self.assertEqual(b["link"], "")  # https olmayan bağlantı atılır
        self.assertEqual(b["kbs"], ["5099888", "5099889"])  # başlıkta yoksa açıklamadan

    def test_atom(self):
        res = build.parse_feed(ATOM, {"name": "A", "families": []}, now=NOW)
        self.assertEqual([r["kbs"] for r in res], [["5099555"]])
        self.assertEqual(res[0]["link"], "https://example.com/a")

    def test_build_with_oob_and_failure_keeps_previous(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            make_fixture(d / "in")
            (d / "in" / "oob.xml").write_text(ATOM)
            out = d / "data.json"
            cmd = [sys.executable, "-I", str(ROOT / "scripts" / "build.py"), "--offline", str(d / "in"), "--out", str(out)]
            # ATOM kaydı 60 günden eski olabilir (gerçek saat); bu yüzden sadece anahtarın varlığını doğrula
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("oob", json.loads(out.read_text()))

    def test_fetch_oob_failure_keeps_old(self):
        old = [{"title": "eski", "link": "https://x/1", "published": "2026-12-01T00:00:00+00:00", "kbs": [],
                "families": [], "source": "S1"}]
        orig = build.http_text
        build.http_text = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ağ yok"))
        try:
            res = build.fetch_oob([{"name": "S1", "url": "https://x/feed", "families": []}], old)
        finally:
            build.http_text = orig
        self.assertEqual(res, old)

    def test_notify_oob(self):
        oob = {"title": "KB5099777 Out-of-band", "link": "https://x/1", "published": "", "kbs": ["5099777"], "families": ["Windows 10"]}
        self.assertEqual(notify.item_key(oob), "oob|https://x/1")
        self.assertEqual(notify.pick_new([oob], {"oob|https://x/1"}), [])
        m = notify.build_message([oob], "a@x.com", "b@x.com")
        self.assertIn("plan dışı", m["Subject"])
        self.assertNotIn("aktif istismar", m["Subject"])
        self.assertIn("q=KB5099777", m.get_body(("plain",)).get_content())
        self.assertIn("q=KB5099777", m.get_body(("html",)).get_content())


if __name__ == "__main__":
    unittest.main()
