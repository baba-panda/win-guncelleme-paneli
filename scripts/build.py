#!/usr/bin/env python3
"""MSRC (CVRF v3) + CISA KEV -> docs/data.json

Windows 10/11 ve Windows Server için "acil" güncellemeleri üretir.
Acil kriterleri:
  - exploited : MSRC "Exploited:Yes" diyor (aktif istismar)
  - kev       : CVE, CISA Known Exploited Vulnerabilities listesinde
  - critical  : CVSS temel puanı >= 9.0

Yalnızca standart kütüphane kullanır (pip kurulumu gerekmez).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CATALOG = "https://www.catalog.update.microsoft.com/Search.aspx?q=KB{kb}"
SUPPORT = "https://support.microsoft.com/help/{kb}"
MONTHS_BACK = 3
CVSS_URGENT = 9.0

WIN_RE = re.compile(r"^Windows (10|11)\b")
SRV_RE = re.compile(r"^Windows Server,? (?:version )?(\d{4}(?: R2)?|\d{2}H\d)\b", re.I)
KB_RE = re.compile(r"\b(\d{6,8})\b")
REASON_ORDER = ["exploited", "kev", "critical"]


# --------------------------------------------------------------------------
# Yardımcılar
# --------------------------------------------------------------------------
def family(product_name: str) -> str | None:
    """'Windows 11 Version 24H2 for x64-based Systems' -> 'Windows 11' vb."""
    m = WIN_RE.match(product_name)
    if m:
        return f"Windows {m.group(1)}"
    m = SRV_RE.match(product_name)
    if m:
        return f"Server {m.group(1).upper()}"
    return None


def fam_sort(f: str):
    if f.startswith("Windows"):
        return (0, 0, False, f)
    v = f.split(" ", 1)[1]
    n = int(re.match(r"\d+", v).group())
    year = n if n > 1000 else 2000 + n
    return (1, year, "R2" in v, v)


def txt(x) -> str:
    if isinstance(x, dict):
        return str(x.get("Value", ""))
    return str(x or "")


def http_text(url: str, accept: str = "application/json", retries: int = 3) -> str:
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "win-urgent-updates/1.0"})
            with urllib.request.urlopen(req, timeout=90) as r:
                return r.read().decode("utf-8-sig", "replace")
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            time.sleep(2 * (i + 1))
    raise RuntimeError(f"İstek başarısız: {url}: {last}")


def http_json(url: str):
    return json.loads(http_text(url))


# --------------------------------------------------------------------------
# Plan dışı (out-of-band) güncellemeler: Microsoft Support RSS beslemeleri
# --------------------------------------------------------------------------
OOB_RE = re.compile(r"out[\s-]*of[\s-]*band", re.I)
KB_TAG_RE = re.compile(r"KB\s?(\d{6,8})", re.I)
OOB_DAYS = 60


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_date(s: str):
    if not s:
        return None
    try:
        dt = parsedate_to_datetime(s)
    except (TypeError, ValueError):
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_feed(xml_text: str, feed: dict, now: datetime | None = None) -> list[dict]:
    """RSS veya Atom beslemesinden başlığında 'Out-of-band' geçen kayıtları çıkarır."""
    now = now or datetime.now(timezone.utc)
    root = ET.fromstring(xml_text)
    out = []
    for el in root.iter():
        if _local(el.tag) not in ("item", "entry"):
            continue
        f = {_local(c.tag): c for c in el}

        def text(name):
            return (f[name].text or "").strip() if name in f else ""

        title = text("title")
        if not OOB_RE.search(title):
            continue
        link = ""
        if "link" in f:
            link = f["link"].get("href") or text("link")
        dt = next((d for d in (_parse_date(text(k)) for k in ("pubDate", "updated", "published")) if d), None)
        if dt and now - dt > timedelta(days=OOB_DAYS):
            continue
        kbs = sorted(set(KB_TAG_RE.findall(title)))
        if not kbs:
            kbs = sorted(set(KB_TAG_RE.findall(text("description") or text("summary"))))
        out.append({
            "title": title,
            "link": link if link.startswith("https://") else "",
            "published": dt.isoformat(timespec="seconds") if dt else "",
            "kbs": kbs,
            "families": list(feed.get("families", [])),
            "source": feed.get("name", ""),
        })
    return out


def load_feeds() -> list[dict]:
    p = ROOT / "config" / "feeds.json"
    return json.loads(p.read_text("utf-8")).get("feeds", []) if p.exists() else []


def fetch_oob(feeds: list[dict], old: list[dict]) -> list[dict]:
    """Bir besleme okunamazsa o beslemenin önceki kayıtları korunur (panel titremesin)."""
    out: list[dict] = []
    for feed in feeds:
        try:
            out += parse_feed(http_text(feed["url"], "application/rss+xml, application/xml, text/xml, */*"), feed)
        except Exception as e:
            print(f"UYARI: '{feed.get('name')}' okunamadı ({e}); önceki kayıtlar korunuyor.", file=sys.stderr)
            out += [o for o in old if o.get("source") == feed.get("name")]
    return dedupe_oob(out)


def dedupe_oob(entries: list[dict]) -> list[dict]:
    seen, res = set(), []
    for e in sorted(entries, key=lambda e: e["published"], reverse=True):
        k = e["link"] or e["title"]
        if k not in seen:
            seen.add(k)
            res.append(e)
    return res


# --------------------------------------------------------------------------
# CVRF ayrıştırma
# --------------------------------------------------------------------------
def parse_doc(doc: dict, doc_id: str) -> dict:
    """Bir aylık CVRF belgesindeki Windows ile ilgili tüm CVE'leri döndürür."""
    pid_fam: dict[str, str] = {}
    for p in (doc.get("ProductTree") or {}).get("FullProductName") or []:
        f = family(p.get("Value", ""))
        if f:
            pid_fam[str(p.get("ProductID"))] = f

    tracking = doc.get("DocumentTracking") or {}
    doc_date = tracking.get("CurrentReleaseDate") or tracking.get("InitialReleaseDate") or ""

    def win(pids) -> list[str]:
        return [str(p) for p in (pids or []) if str(p) in pid_fam]

    def applies(pids) -> bool:
        # ProductID listesi yoksa kayıt tüm ürünler için geçerli sayılır
        return (not pids) or bool(win(pids))

    out: dict = {}
    for v in doc.get("Vulnerability") or []:
        cve = v.get("CVE")
        if not cve:
            continue

        exploited = any(
            "Exploited:Yes" in txt(t.get("Description")) and applies(t.get("ProductID"))
            for t in v.get("Threats") or []
        )

        cvss = 0.0
        for s in v.get("CVSSScoreSets") or []:
            if applies(s.get("ProductID")):
                try:
                    cvss = max(cvss, float(s.get("BaseScore") or 0))
                except (TypeError, ValueError):
                    pass

        fams: set[str] = set()
        for st in v.get("ProductStatuses") or []:
            if st.get("Type") == 3:  # Known Affected
                fams.update(pid_fam[p] for p in win(st.get("ProductID")))

        kbs: dict[str, dict] = {}
        for r in v.get("Remediations") or []:
            if r.get("Type") != 2:  # 2 = Vendor Fix
                continue
            rf = {pid_fam[p] for p in win(r.get("ProductID"))}
            m = KB_RE.search(txt(r.get("Description")))
            if not rf or not m:
                continue
            kb = m.group(1)
            url = r.get("URL") or ""
            if not url.startswith("https://"):
                url = SUPPORT.format(kb=kb)
            e = kbs.setdefault(kb, {"kb": kb, "url": url, "catalog": CATALOG.format(kb=kb), "families": set()})
            e["families"].update(rf)
            fams.update(rf)

        if not fams:
            continue  # Windows ile ilgisiz (ör. yalnızca Edge/Office)

        dates = [h.get("Date") for h in v.get("RevisionHistory") or [] if h.get("Date")]
        out[cve] = {
            "cve": cve,
            "title": txt(v.get("Title")),
            "cvss": cvss,
            "exploited": exploited,
            "families": fams,
            "kbs": kbs,
            "released": max(dates) if dates else doc_date,
            "doc": doc_id,
        }
    return out


def merge(a: dict, b: dict) -> dict:
    """a eski, b yeni kayıt."""
    a["cvss"] = max(a["cvss"], b["cvss"])
    a["exploited"] = a["exploited"] or b["exploited"]
    a["families"] |= b["families"]
    for kb, e in b["kbs"].items():
        if kb in a["kbs"]:
            a["kbs"][kb]["families"] |= e["families"]
        else:
            a["kbs"][kb] = e
    a["title"] = b["title"] or a["title"]
    a["released"] = max(a["released"], b["released"])
    a["doc"] = b["doc"]
    return a


def finalize(e: dict, kev_map: dict) -> dict | None:
    reasons = []
    if e["exploited"]:
        reasons.append("exploited")
    if e["cve"] in kev_map:
        reasons.append("kev")
    if e["cvss"] >= CVSS_URGENT:
        reasons.append("critical")
    if not reasons:
        return None
    return {
        "cve": e["cve"],
        "title": e["title"],
        "cvss": e["cvss"],
        "reasons": [r for r in REASON_ORDER if r in reasons],
        "families": sorted(e["families"], key=fam_sort),
        "kbs": [
            {**k, "families": sorted(k["families"], key=fam_sort)}
            for k in sorted(e["kbs"].values(), key=lambda k: k["kb"])
        ],
        "released": e["released"],
        "doc": e["doc"],
        "kev_added": kev_map.get(e["cve"]),
    }


def build(updates: dict, kev: dict, get_doc, months: int = MONTHS_BACK) -> dict:
    kev_map = {k["cveID"]: k.get("dateAdded") for k in kev.get("vulnerabilities", []) if k.get("cveID")}
    docs = sorted(updates.get("value", []), key=lambda u: u.get("CurrentReleaseDate") or "", reverse=True)[:months]

    merged: dict = {}
    for u in reversed(docs):  # eski -> yeni
        for cve, e in parse_doc(get_doc(u), u["ID"]).items():
            merged[cve] = merge(merged[cve], e) if cve in merged else e

    items = [i for i in (finalize(e, kev_map) for e in merged.values()) if i]
    # Önce istismar edilenler, sonra tarih (yeni -> eski), sonra CVSS
    items.sort(key=lambda i: (i["cvss"], i["cve"]), reverse=True)
    items.sort(key=lambda i: i["released"], reverse=True)
    items.sort(key=lambda i: not ({"exploited", "kev"} & set(i["reasons"])))

    return {
        "docs": [u["ID"] for u in docs],
        "families": sorted({f for i in items for f in i["families"]}, key=fam_sort),
        "items": items,
    }


# --------------------------------------------------------------------------
# Kaynaklar
# --------------------------------------------------------------------------
def load_online():
    updates = http_json(f"{MSRC}/updates")
    kev = http_json(KEV_URL)
    return updates, kev, lambda u: http_json(u.get("CvrfUrl") or f"{MSRC}/cvrf/{u['ID']}")


def load_offline(d: str):
    p = Path(d)
    updates = json.loads((p / "updates.json").read_text("utf-8"))
    kev = json.loads((p / "kev.json").read_text("utf-8"))
    return updates, kev, lambda u: json.loads((p / "cvrf" / f"{u['ID']}.json").read_text("utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", help="updates.json, kev.json, cvrf/<ID>.json içeren klasör (test)")
    ap.add_argument("--out", default=str(ROOT / "docs" / "data.json"))
    args = ap.parse_args()

    try:
        updates, kev, get_doc = load_offline(args.offline) if args.offline else load_online()
        result = build(updates, kev, get_doc)
    except Exception as e:  # önceki data.json korunur, workflow bir sonraki saatte tekrar dener
        print(f"HATA: {e}", file=sys.stderr)
        return 1

    out = Path(args.out)
    old = json.loads(out.read_text("utf-8")) if out.exists() else {}

    if args.offline:
        p = Path(args.offline) / "oob.xml"
        result["oob"] = dedupe_oob(parse_feed(p.read_text("utf-8-sig"), {"name": "test", "families": []})) if p.exists() else []
    else:
        result["oob"] = fetch_oob(load_feeds(), old.get("oob", []))

    js = out.with_name("data.js")  # panel dosyadan (file://) açılınca fetch çalışmadığı için aynı veri .js olarak da yazılır
    if old.get("items") == result["items"] and old.get("oob", []) == result["oob"]:
        if old and not js.exists():
            js.write_text("window.WIN_DATA = " + json.dumps(old, ensure_ascii=False) + ";\n", "utf-8")
        print(f"Değişiklik yok ({len(result['items'])} acil kayıt, {len(result['oob'])} plan dışı).")
        return 0

    result["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", "utf-8")
    js.write_text("window.WIN_DATA = " + json.dumps(result, ensure_ascii=False) + ";\n", "utf-8")
    print(f"{len(result['items'])} acil kayıt, {len(result['oob'])} plan dışı güncelleme yazıldı -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
