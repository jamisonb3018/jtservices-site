#!/usr/bin/env python3
"""Pull public CISA feeds and write data/advisories.json for the Threat watch section.

Runs in GitHub Actions on a schedule. Standard library only.
Sources (public, official):
  - CISA Known Exploited Vulnerabilities catalog (JSON, with the cisagov GitHub mirror as fallback)
  - CISA Alerts RSS and CISA Cybersecurity Advisories RSS
If a source fails, the last good data for it is kept so the site never goes blank.
"""
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

OUT = os.path.join(os.path.dirname(__file__), "..", "data", "advisories.json")

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
RSS_FEEDS = [
    ("Alert", "https://www.cisa.gov/cybersecurity-advisories/alerts.xml"),
    ("Advisory", "https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml"),
]
MAX_ITEMS = 6
# Daily "CISA Adds N Known Exploited Vulnerabilities to Catalog" posts duplicate the KEV panel.
NOISE = re.compile(r"^CISA Adds .*Known Exploited Vulnerabilit", re.I)
UA = "jtservices-site advisories bot (+https://www.jtservices-llc.com)"


def get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def safe_link(url):
    url = (url or "").strip()
    return url if url.startswith("https://") else ""


def fetch_kev():
    data = None
    for url in KEV_URLS:
        try:
            data = json.loads(get(url))
            break
        except Exception as e:  # noqa: BLE001
            print(f"KEV fetch failed from {url}: {e}", file=sys.stderr)
    if not data:
        return None
    vulns = sorted(data.get("vulnerabilities", []), key=lambda v: v.get("dateAdded", ""), reverse=True)
    today = datetime.now(timezone.utc).date()

    def added_since(days):
        cutoff = (today - timedelta(days=days)).isoformat()
        return sum(1 for v in vulns if v.get("dateAdded", "") >= cutoff)

    recent = [
        {
            "cve": v.get("cveID", ""),
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""),
            "added": v.get("dateAdded", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known",
            "link": f"https://nvd.nist.gov/vuln/detail/{v.get('cveID', '')}",
        }
        for v in vulns[:MAX_ITEMS]
    ]
    return {
        "total": data.get("count", len(vulns)),
        "added7": added_since(7),
        "added30": added_since(30),
        "recent": recent,
    }


def fetch_rss():
    items, ok = [], False
    for kind, url in RSS_FEEDS:
        try:
            root = ET.fromstring(get(url))
            ok = True
        except Exception as e:  # noqa: BLE001
            print(f"RSS fetch failed from {url}: {e}", file=sys.stderr)
            continue
        for it in root.iter("item"):
            title = (it.findtext("title") or "").strip()
            link = safe_link(it.findtext("link"))
            try:
                dt = parsedate_to_datetime(it.findtext("pubDate") or "")
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                date = dt.astimezone(timezone.utc).date().isoformat()
            except Exception:  # noqa: BLE001
                date = ""
            if title and link and not NOISE.match(title):
                items.append({"type": kind, "title": title, "link": link, "date": date})
    if not ok:
        return None
    seen, out = set(), []
    for i in sorted(items, key=lambda x: x["date"], reverse=True):
        if i["link"] in seen:
            continue
        seen.add(i["link"])
        out.append(i)
    return out[:MAX_ITEMS]


def main():
    try:
        with open(OUT) as f:
            old = json.load(f)
    except Exception:  # noqa: BLE001
        old = {}

    kev = fetch_kev()
    alerts = fetch_rss()
    new = {
        "kev": kev if kev is not None else old.get("kev"),
        "alerts": alerts if alerts is not None else old.get("alerts", []),
    }

    # Only rewrite (and so only commit) when the content actually changed.
    if new == {"kev": old.get("kev"), "alerts": old.get("alerts", [])}:
        print("No changes.")
        return
    new["generated"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump(new, f, indent=1)
        f.write("\n")
    print("Updated", OUT)


if __name__ == "__main__":
    main()
