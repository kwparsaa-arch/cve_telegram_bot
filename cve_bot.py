#!/usr/bin/env python3
# Created by kw parsa
"""Telegram CVE notifier: NVD + CISA KEV, with Persian descriptions."""
import html
import logging
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone

import requests
from dotenv import load_dotenv

load_dotenv()

BOT_TOKEN = os.environ["BOT_TOKEN"]
CHAT_ID = os.environ["CHAT_ID"]
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
INTERVAL = int(os.getenv("INTERVAL_MINUTES", "15")) * 60
MIN_CVSS = float(os.getenv("MIN_CVSS", "7.0"))
SEND_UNSCORED = os.getenv("SEND_UNSCORED", "0") == "1"
KEYWORDS = [k.strip().lower() for k in os.getenv("KEYWORDS", "").split(",") if k.strip()]
MAX_PER_CYCLE = int(os.getenv("MAX_PER_CYCLE", "20"))
LOOKBACK_HOURS = int(os.getenv("LOOKBACK_HOURS", "48"))
TRANSLATE = os.getenv("TRANSLATE", "1") == "1"

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("cve-bot")

db = sqlite3.connect("cve_bot.db")
db.execute("CREATE TABLE IF NOT EXISTS sent (id TEXT PRIMARY KEY, at TEXT)")


def fetch_recent():
    """All CVEs published within the lookback window."""
    now = datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S.000+00:00"
    params = {
        "pubStartDate": (now - timedelta(hours=LOOKBACK_HOURS)).strftime(fmt),
        "pubEndDate": now.strftime(fmt),
        "resultsPerPage": 2000,
        "startIndex": 0,
    }
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    items = []
    while True:
        r = requests.get(NVD_URL, params=params, headers=headers, timeout=60)
        r.raise_for_status()
        data = r.json()
        items += [v["cve"] for v in data["vulnerabilities"]]
        params["startIndex"] += data["resultsPerPage"]
        if params["startIndex"] >= data["totalResults"] or not data["resultsPerPage"]:
            return items
        time.sleep(6)  # NVD rate limit


def fetch_kev():
    """IDs of actively exploited CVEs. Failure here must not stop the bot."""
    try:
        r = requests.get(KEV_URL, timeout=60)
        r.raise_for_status()
        return {v["cveID"] for v in r.json()["vulnerabilities"]}
    except (requests.RequestException, ValueError, KeyError) as e:
        log.warning("KEV unavailable: %s", e)
        return set()


def get_score(cve):
    """Newest CVSS version first; NVD's own (Primary) score preferred."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            m = next((x for x in entries if x.get("type") == "Primary"), entries[0])
            data = m["cvssData"]
            severity = data.get("baseSeverity") or m.get("baseSeverity", "")
            return data["baseScore"], severity
    return None, ""


def english_description(cve):
    return next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")


def translate(text):
    if not TRANSLATE:
        return text
    try:
        from deep_translator import GoogleTranslator
        return GoogleTranslator(source="en", target="fa").translate(text[:4500]) or text
    except Exception as e:  # the library raises many unrelated types
        log.warning("Translation failed: %s", e)
        return text


def build_message(cve, score, severity, exploited):
    cid = cve["id"]
    icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")
    lines = [f"{icon} <b>{cid}</b>"]
    if exploited:
        lines.append("🚨 <b>در حال سوءاستفادهٔ فعال (CISA KEV)</b>")
    lines.append(f"امتیاز CVSS: {score} ({severity})" if score is not None else "امتیاز CVSS: هنوز ثبت نشده")
    cwes = {d["value"] for w in cve.get("weaknesses", []) for d in w["description"]
            if d["value"].startswith("CWE-")}
    if cwes:
        lines.append("نوع ضعف: " + ", ".join(sorted(cwes)))
    lines.append("تاریخ انتشار: " + cve["published"][:10])
    desc = translate(english_description(cve))
    if len(desc) > 1500:
        desc = desc[:1500] + "…"
    lines += ["", "📝 " + html.escape(desc), "",
              f'<a href="https://nvd.nist.gov/vuln/detail/{cid}">جزئیات در NVD</a>']
    refs = cve.get("references", [])
    if refs:
        lines.append(f'<a href="{html.escape(refs[0]["url"])}">منبع / advisory</a>')
    return "\n".join(lines)


def send(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = {"chat_id": CHAT_ID, "text": text, "parse_mode": "HTML",
               "link_preview_options": {"is_disabled": True}}
    for _ in range(3):
        try:
            r = requests.post(url, json=payload, timeout=30)
        except requests.RequestException as e:
            # Only the class name: the full error contains the bot token.
            log.error("Telegram connection error: %s", type(e).__name__)
            time.sleep(10)
            continue
        if r.ok:
            return True
        if r.status_code == 429:
            time.sleep(r.json().get("parameters", {}).get("retry_after", 30))
            continue
        log.error("Telegram error %s: %s", r.status_code, r.text)
        return False
    return False


def run_cycle():
    cves = fetch_recent()
    kev = fetch_kev()
    queue = []
    for cve in cves:
        cid = cve["id"]
        if cve.get("vulnStatus") == "Rejected":
            continue
        if db.execute("SELECT 1 FROM sent WHERE id=?", (cid,)).fetchone():
            continue
        if KEYWORDS and not any(k in english_description(cve).lower() for k in KEYWORDS):
            continue
        score, severity = get_score(cve)
        exploited = cid in kev
        # Actively exploited CVEs bypass the score filter.
        if not exploited:
            if score is None and not SEND_UNSCORED:
                continue
            if score is not None and score < MIN_CVSS:
                continue
        queue.append((cve, score, severity, exploited))

    queue.sort(key=lambda x: (not x[3], x[0]["published"]))
    log.info("%d fetched, %d pending", len(cves), len(queue))
    for cve, score, severity, exploited in queue[:MAX_PER_CYCLE]:
        if send(build_message(cve, score, severity, exploited)):
            db.execute("INSERT OR IGNORE INTO sent VALUES (?, ?)",
                       (cve["id"], datetime.now(timezone.utc).isoformat()))
            db.commit()
        time.sleep(3)  # stay under Telegram's per-chat limit


if __name__ == "__main__":
    log.info("Bot started")
    while True:
        try:
            run_cycle()
        except Exception:
            log.exception("Cycle failed")
        time.sleep(INTERVAL)
