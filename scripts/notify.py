#!/usr/bin/env python3
"""docs/data.json'daki yeni acil kayıtlar ve plan dışı (OOB) güncellemeler için e-posta gönderir.

Ortam değişkenleri: SMTP_HOST, SMTP_PORT (587), SMTP_USER, SMTP_PASS,
MAIL_TO, MAIL_FROM (varsayılan SMTP_USER), PANEL_URL (isteğe bağlı).

Gönderilen kayıtlar state/notified.json içinde tutulur. İlk çalıştırmada
mevcut kayıtlar sessizce "görüldü" sayılır (mail seli olmaması için).
"""
from __future__ import annotations

import argparse
import html
import json
import os
import smtplib
import sys
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "docs" / "data.json"
STATE = ROOT / "state" / "notified.json"
CATALOG = "https://www.catalog.update.microsoft.com/Search.aspx?q=KB{kb}"
LABEL = {
    "exploited": "Aktif istismar (MSRC)",
    "kev": "CISA KEV listesinde",
    "critical": "CVSS ≥ 9.0",
}


def is_cve(i: dict) -> bool:
    return "cve" in i


def item_key(i: dict) -> str:
    """CVE: nedenleri veya KB listesi değişirse yeniden bildirilir. OOB: bağlantısı kimliktir."""
    if not is_cve(i):
        return "oob|" + (i.get("link") or i["title"])
    return "|".join([i["cve"], ",".join(sorted(i["reasons"])), ",".join(sorted(k["kb"] for k in i["kbs"]))])


def pick_new(items: list[dict], seen: set[str]) -> list[dict]:
    return [i for i in items if item_key(i) not in seen]


def build_message(new: list[dict], sender: str, to: str, panel_url: str = "") -> EmailMessage:
    cves = [i for i in new if is_cve(i)]
    oobs = [i for i in new if not is_cve(i)]
    urgent = any({"exploited", "kev"} & set(i["reasons"]) for i in cves)
    parts = []
    if cves:
        parts.append(f"{len(cves)} yeni acil kayıt")
    if oobs:
        parts.append(f"{len(oobs)} plan dışı (OOB) güncelleme")
    subject = "Windows acil güncelleme: " + ", ".join(parts) + (" – aktif istismar var" if urgent else "")

    text, rows = [], []
    for i in cves:
        reasons = ", ".join(LABEL[r] for r in i["reasons"])
        fams = ", ".join(i["families"])
        text.append(
            f"{i['cve']}  CVSS {i['cvss']:.1f}\n  {i['title']}\n  Neden: {reasons}\n  Etkilenen: {fams}\n"
            + "".join(f"  KB{k['kb']} ({', '.join(k['families'])}): {k['catalog']}\n" for k in i["kbs"])
        )
        links = "<br>".join(
            f"<a href=\"{html.escape(k['catalog'])}\">KB{html.escape(k['kb'])}</a> "
            f"<span style=\"color:#666\">({html.escape(', '.join(k['families']))})</span>"
            for k in i["kbs"]
        )
        rows.append(
            "<div style=\"border:1px solid #ddd;border-radius:8px;padding:12px;margin:10px 0\">"
            f"<b>{html.escape(i['cve'])}</b> &middot; CVSS {i['cvss']:.1f}<br>"
            f"{html.escape(i['title'])}<br>"
            f"<span style=\"color:#b00020\">{html.escape(reasons)}</span><br>"
            f"<span style=\"color:#666\">Etkilenen: {html.escape(fams)}</span><br>{links}</div>"
        )
    for o in oobs:
        fams = ", ".join(o.get("families") or []) or "belirtilmemiş"
        cat = [(kb, CATALOG.format(kb=kb)) for kb in o["kbs"]]
        text.append(
            f"[Plan dışı] {o['title']}\n  Etkilenen: {fams}\n"
            + (f"  {o['link']}\n" if o["link"] else "")
            + "".join(f"  KB{kb}: {url}\n" for kb, url in cat)
        )
        title = html.escape(o["title"])
        head = f"<a href=\"{html.escape(o['link'])}\">{title}</a>" if o["link"] else title
        links = "<br>".join(f"<a href=\"{html.escape(url)}\">KB{html.escape(kb)} (Update Catalog)</a>" for kb, url in cat)
        rows.append(
            "<div style=\"border:1px solid #ddd;border-left:4px solid #8a5a00;border-radius:8px;padding:12px;margin:10px 0\">"
            f"<b>Plan dışı güncelleme</b><br>{head}<br>"
            f"<span style=\"color:#666\">Etkilenen: {html.escape(fams)}</span><br>{links}</div>"
        )
    if panel_url:
        text.append(f"Panel: {panel_url}")
        rows.append(f"<p><a href=\"{html.escape(panel_url)}\">Paneli aç</a></p>")

    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, sender, to
    msg.set_content("\n".join(text))
    msg.add_alternative("<html><body style=\"font-family:sans-serif\">" + "".join(rows) + "</body></html>", subtype="html")
    return msg


def smtp_configured() -> bool:
    return bool(os.environ.get("SMTP_HOST") and os.environ.get("MAIL_TO"))


def send(msg: EmailMessage) -> None:
    host = os.environ["SMTP_HOST"]
    port = int(os.environ.get("SMTP_PORT") or "587")
    user, pw = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASS")
    smtp = smtplib.SMTP_SSL(host, port, timeout=30) if port == 465 else smtplib.SMTP(host, port, timeout=30)
    with smtp as s:
        if port != 465:
            s.starttls()
        if user:
            s.login(user, pw or "")
        s.send_message(msg)


def sender_addr() -> str:
    return os.environ.get("MAIL_FROM") or os.environ.get("SMTP_USER") or os.environ["MAIL_TO"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--test-mail", action="store_true", help="SMTP ayarlarını denemek için tek bir test maili yolla")
    args = ap.parse_args()

    if args.test_mail:
        if not smtp_configured():
            print("SMTP_HOST ve MAIL_TO tanımlı değil.", file=sys.stderr)
            return 1
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = "Windows güncelleme paneli: test maili", sender_addr(), os.environ["MAIL_TO"]
        msg.set_content("SMTP ayarları çalışıyor.")
        send(msg)
        print("Test maili gönderildi.")
        return 0

    if not DATA.exists():
        print("data.json yok, atlanıyor.")
        return 0
    data = json.loads(DATA.read_text("utf-8"))
    items = data.get("items", []) + data.get("oob", [])
    keys = {item_key(i) for i in items}

    if not STATE.exists():
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps({"keys": sorted(keys)}, indent=2) + "\n", "utf-8")
        print(f"İlk çalıştırma: {len(keys)} mevcut kayıt sessizce işaretlendi, mail gönderilmedi.")
        return 0

    seen = set(json.loads(STATE.read_text("utf-8")).get("keys", []))
    new = pick_new(items, seen)
    if not new:
        print("Yeni kayıt yok.")
        return 0
    if not smtp_configured():
        print(f"{len(new)} yeni kayıt var ama SMTP_HOST/MAIL_TO tanımlı değil; mail atılmadı.", file=sys.stderr)
        return 0

    send(build_message(new, sender_addr(), os.environ["MAIL_TO"], os.environ.get("PANEL_URL", "")))
    STATE.write_text(json.dumps({"keys": sorted(seen | keys)}, indent=2) + "\n", "utf-8")
    print(f"{len(new)} yeni kayıt için mail gönderildi.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
