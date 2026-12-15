# ioc-checker

A small Python tool for SOC triage: give it a list of IPs, domains and file hashes, and it checks each one against **AbuseIPDB** and **VirusTotal**, gives a verdict, and writes a **CSV ready to paste into an incident ticket**.

Built to save the 5–10 minutes an analyst spends copy-pasting IOCs into reputation sites during every alert.

## What it does

- Works out what each IOC is (public IP, private IP, domain, MD5, SHA1, SHA256)
- Un-defangs IOCs pasted from reports (`evil[.]com` → `evil.com`)
- Skips private IPs (no point looking up `192.168.x.x`)
- AbuseIPDB: abuse confidence score, report count, country (IPs)
- VirusTotal: how many engines flag it (IPs, domains, hashes)
- Verdict: `MALICIOUS - escalate` / `SUSPICIOUS - review` / `No known bad reputation`
- Respects the VirusTotal free-tier limit (4 requests a minute)

## Setup

```bash
pip install -r requirements.txt
export ABUSEIPDB_KEY="your-key"    # free account at abuseipdb.com
export VT_API_KEY="your-key"       # free account at virustotal.com
```

## Usage

```bash
python3 ioc_checker.py sample_iocs.txt -o results.csv
```

## Example output

Without API keys the script stops before any lookup, so you can check it's wired up first:

```text
$ python3 ioc_checker.py sample_iocs.txt
Set ABUSEIPDB_KEY and/or VT_API_KEY first (see the README).
```

This is how it reads `sample_iocs.txt` before any lookup: comment lines dropped, `example[.]com` un-defanged, each IOC classified (real output of `load_iocs()` and `classify()`):

```text
8.8.8.8                                                            ip
1.1.1.1                                                            ip
192.168.1.20                                                       private_ip   (skipped, never looked up)
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f   sha256
example.com                                                        domain
```

With keys set, each line prints as `[verdict] ioc (type)`, for example `[skip] 192.168.1.20 (skipped: private IP)`, and the CSV gets the columns `ioc, type, abuse_score, abuse_reports, country, vt_malicious, vt_total, verdict, note`.

## Test status

| Part | Status |
|---|---|
| Parsing, un-defanging, classifying, skipping private IPs | Tested on `sample_iocs.txt` (output above) |
| Live AbuseIPDB and VirusTotal lookups | Needs my API keys; live run not pasted here yet |

## Verdict logic

| Condition | Verdict |
|---|---|
| AbuseIPDB score ≥ 75 **or** ≥ 5 VirusTotal engines | MALICIOUS - escalate |
| AbuseIPDB score ≥ 25 **or** ≥ 1 VirusTotal engine | SUSPICIOUS - review |
| Otherwise | No known bad reputation |

Thresholds are a starting point; a real SOC would tune them against its own false positives.

## Limitations (and what I'd add next)

- Reputation is not proof: a clean result doesn't mean safe (new infrastructure has no history).
- Free API tiers are slow for big lists.
- If a lookup fails (network error, bad key, rate limit), the row's verdict still reads "No known bad reputation" and the error is only in the `note` column. Check `note` before trusting a clean verdict; next fix is a separate `LOOKUP FAILED` verdict.
- Next: URLhaus / AlienVault OTX lookups, JSON output for SIEM ingestion, caching repeated lookups.

## How I'd explain it in an interview

**What problem does it solve?** During triage you check every IP and hash in an alert. Doing it by hand is slow and inconsistent. This does it in one command and gives a ticket-ready CSV.

**Why skip private IPs?** RFC 1918 addresses (10.x, 172.16–31.x, 192.168.x) only exist inside a network, so threat-intel sites have nothing on them. Looking them up wastes API quota.

**Why the 15-second sleep?** VirusTotal's free API allows 4 lookups a minute. Going faster gets HTTP 429 errors.

**Why use environment variables for the API keys?** So keys never end up in the code or on GitHub, where bots scrape leaked keys within minutes.

**What does a 404 from VirusTotal mean?** VirusTotal has never seen that file. For a hash in a phishing attachment, that's interesting in itself: it could be new or targeted malware.

---
_Built with AI assistance. The output above is from real runs; live lookups need API keys._
