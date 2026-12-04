#!/usr/bin/env python3
"""
lm_audit_logs.py

Pulls LogicMonitor access/audit log entries (Settings > Audit Logs) for a
recent time window -- the last 60 minutes by default -- and prints them,
optionally saving to CSV or JSON.

Authentication (environment variables, same as lm_windows_instances.py)
  LM_COMPANY      your portal name, e.g. "acme" for acme.logicmonitor.com
  and EITHER
  LM_ACCESS_ID + LM_ACCESS_KEY   (LMv1 API token)
  OR
  LM_BEARER_TOKEN               (bearer token)

The API user's role needs permission to view audit logs (Settings > Access Logs).

Usage examples
  python lm_audit_logs.py                       # last hour
  python lm_audit_logs.py --minutes 15
  python lm_audit_logs.py --user jsmith
  python lm_audit_logs.py --contains "login"
  python lm_audit_logs.py --csv audit.csv --json audit.json

Requires:  pip install requests
"""

import argparse
import base64
import csv
import hashlib
import hmac
import json
import os
import sys
import time
from datetime import datetime, timezone

import requests

API_VERSION = "3"
PAGE_SIZE = 1000
RESOURCE_PATH = "/setting/accesslogs"


class LMClient:
    def __init__(self, company, access_id=None, access_key=None, bearer=None):
        self.base = f"https://{company}.logicmonitor.com/santaba/rest"
        self.access_id = access_id
        self.access_key = access_key
        self.bearer = bearer
        self.session = requests.Session()

    def _auth_header(self, verb, resource_path, data=""):
        if self.bearer:
            return f"Bearer {self.bearer}"
        epoch = str(int(time.time() * 1000))
        msg = verb + epoch + data + resource_path
        digest = hmac.new(self.access_key.encode(), msg.encode(), hashlib.sha256).hexdigest()
        signature = base64.b64encode(digest.encode()).decode()
        return f"LMv1 {self.access_id}:{signature}:{epoch}"

    def get(self, resource_path, params=None, retries=5):
        url = self.base + resource_path
        for attempt in range(retries):
            headers = {
                "Authorization": self._auth_header("GET", resource_path),
                "X-Version": API_VERSION,
                "Content-Type": "application/json",
            }
            resp = self.session.get(url, headers=headers, params=params, timeout=60)
            if resp.status_code == 429 or resp.status_code >= 500:
                wait = int(resp.headers.get("X-Rate-Limit-Window", 0) or 0) or (2 ** attempt)
                time.sleep(min(wait, 60))
                continue
            if resp.status_code == 401:
                sys.exit("Authentication failed (401). Check LM_COMPANY and your API credentials.")
            if resp.status_code == 403:
                sys.exit("Permission denied (403). The API user's role needs access to audit logs.")
            resp.raise_for_status()
            return resp.json()
        raise RuntimeError(f"Gave up on {resource_path} after {retries} attempts")


def fetch_logs(lm, since_epoch, user=None):
    filters = [f'happenedOn>:"{since_epoch}"']
    if user:
        filters.append(f'username:"{user}"')
    params = {
        "filter": ",".join(filters),
        "sort": "-happenedOn",
        "size": PAGE_SIZE,
    }
    items, offset = [], 0
    while True:
        params["offset"] = offset
        data = lm.get(RESOURCE_PATH, params)
        page = data.get("items", [])
        items.extend(page)
        offset += len(page)
        if not page or offset >= abs(data.get("total", 0)):
            break
    # Safety net in case the server ignores part of the filter.
    items = [i for i in items if int(i.get("happenedOn") or 0) >= since_epoch]
    if user:
        items = [i for i in items if (i.get("username") or "").lower() == user.lower()]
    return items


def fmt_time(epoch):
    try:
        return datetime.fromtimestamp(int(epoch)).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    except (TypeError, ValueError):
        return ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--minutes", type=int, default=60, help="How far back to look (default 60)")
    ap.add_argument("--user", help="Only entries for this username")
    ap.add_argument("--contains", help="Only entries whose description contains this text (case-insensitive)")
    ap.add_argument("--csv", help="Save results to this CSV file")
    ap.add_argument("--json", help="Save raw results to this JSON file")
    args = ap.parse_args()

    company = os.environ.get("LM_COMPANY")
    access_id = os.environ.get("LM_ACCESS_ID")
    access_key = os.environ.get("LM_ACCESS_KEY")
    bearer = os.environ.get("LM_BEARER_TOKEN")
    if not company or not (bearer or (access_id and access_key)):
        sys.exit("Set LM_COMPANY and either LM_BEARER_TOKEN or LM_ACCESS_ID + LM_ACCESS_KEY.")

    lm = LMClient(company, access_id, access_key, bearer)
    since = int(time.time()) - args.minutes * 60
    print(f"Audit log entries since {fmt_time(since)} (last {args.minutes} min)\n")

    logs = fetch_logs(lm, since, args.user)
    if args.contains:
        needle = args.contains.lower()
        logs = [l for l in logs if needle in (l.get("description") or "").lower()]

    if not logs:
        print("No entries found.")
    for l in logs:
        desc = " ".join((l.get("description") or "").split())
        print(f"{fmt_time(l.get('happenedOn'))}  {l.get('username', ''):<25} {l.get('ip', ''):<16} {desc}")
    print(f"\n{len(logs)} entries")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["time", "epoch", "username", "ip", "description", "id"])
            for l in logs:
                w.writerow([fmt_time(l.get("happenedOn")), l.get("happenedOn"), l.get("username"),
                            l.get("ip"), l.get("description"), l.get("id")])
        print(f"Saved CSV to {args.csv}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(logs, f, indent=2)
        print(f"Saved JSON to {args.json}")


if __name__ == "__main__":
    main()