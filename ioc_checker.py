#!/usr/bin/env python3
"""
ioc_checker.py - check IPs, domains and file hashes against AbuseIPDB and VirusTotal,
then write a CSV you can paste straight into a SOC ticket.

Usage:
    export ABUSEIPDB_KEY="your-key"      # free key: abuseipdb.com
    export VT_API_KEY="your-key"         # free key: virustotal.com
    python3 ioc_checker.py iocs.txt -o results.csv

iocs.txt holds one IOC per line. Lines starting with # are ignored.
"""

import argparse
import csv
import ipaddress
import os
import re
import sys
import time

import requests

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_URL = "https://www.virustotal.com/api/v3"
VT_FREE_DELAY = 15  # VirusTotal free tier allows 4 requests a minute

HASH_PATTERNS = {
    "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
}
DOMAIN_PATTERN = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")


def classify(ioc):
    """Work out what kind of IOC a string is: ip, md5, sha1, sha256, domain or unknown."""
    try:
        ip = ipaddress.ip_address(ioc)
        return "private_ip" if ip.is_private else "ip"
    except ValueError:
        pass
    for name, pattern in HASH_PATTERNS.items():
        if pattern.match(ioc):
            return name
    if DOMAIN_PATTERN.match(ioc):
        return "domain"
    return "unknown"


def defang(ioc):
    """Turn 1.2.3[.]4 or evil[.]com back into a normal IOC (analysts often paste defanged ones)."""
    return ioc.replace("[.]", ".").replace("hxxp", "http").strip()


def check_abuseipdb(ip, key):
    """Return (abuse score 0-100, number of reports, country) for a public IP."""
    resp = requests.get(
        ABUSEIPDB_URL,
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()["data"]
    return data["abuseConfidenceScore"], data["totalReports"], data.get("countryCode", "")


def check_virustotal(ioc, kind, key):
    """Return (malicious engine count, total engines) for an IP, domain or hash."""
    path = {"ip": "ip_addresses", "domain": "domains"}.get(kind, "files")
    resp = requests.get(f"{VT_URL}/{path}/{ioc}", headers={"x-apikey": key}, timeout=15)
    if resp.status_code == 404:
        return 0, 0  # VirusTotal has never seen it
    resp.raise_for_status()
    stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
    return stats.get("malicious", 0), sum(stats.values())


def verdict(abuse_score, vt_malicious):
    """Simple triage rule: escalate anything clearly bad, review the grey area."""
    if (abuse_score or 0) >= 75 or (vt_malicious or 0) >= 5:
        return "MALICIOUS - escalate"
    if (abuse_score or 0) >= 25 or (vt_malicious or 0) >= 1:
        return "SUSPICIOUS - review"
    return "No known bad reputation"


def load_iocs(path):
    with open(path, encoding="utf-8") as f:
        lines = [defang(line) for line in f if line.strip() and not line.startswith("#")]
    return list(dict.fromkeys(lines))  # remove duplicates, keep order


def main():
    parser = argparse.ArgumentParser(description="Check IOCs against AbuseIPDB and VirusTotal.")
    parser.add_argument("input", help="text file, one IOC per line")
    parser.add_argument("-o", "--output", default="ioc_results.csv", help="CSV file to write")
    args = parser.parse_args()

    abuse_key = os.environ.get("ABUSEIPDB_KEY")
    vt_key = os.environ.get("VT_API_KEY")
    if not abuse_key and not vt_key:
        sys.exit("Set ABUSEIPDB_KEY and/or VT_API_KEY first (see the README).")

    rows = []
    for ioc in load_iocs(args.input):
        kind = classify(ioc)
        row = {"ioc": ioc, "type": kind, "abuse_score": "", "abuse_reports": "",
               "country": "", "vt_malicious": "", "vt_total": "", "verdict": "", "note": ""}

        if kind in ("unknown", "private_ip"):
            row["note"] = "skipped: private IP" if kind == "private_ip" else "skipped: not a valid IOC"
            rows.append(row)
            print(f"[skip] {ioc} ({row['note']})")
            continue

        try:
            if kind == "ip" and abuse_key:
                row["abuse_score"], row["abuse_reports"], row["country"] = check_abuseipdb(ioc, abuse_key)
            if vt_key:
                row["vt_malicious"], row["vt_total"] = check_virustotal(ioc, kind, vt_key)
                time.sleep(VT_FREE_DELAY)
        except requests.RequestException as err:
            row["note"] = f"lookup failed: {err}"

        row["verdict"] = verdict(row["abuse_score"] or 0, row["vt_malicious"] or 0)
        rows.append(row)
        print(f"[{row['verdict']}] {ioc} ({kind})")

    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["ioc"])
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nWrote {len(rows)} results to {args.output}")


if __name__ == "__main__":
    main()
