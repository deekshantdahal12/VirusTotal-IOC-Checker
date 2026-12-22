"""Check IPs, domains, URLs and file hashes against the VirusTotal API."""

import argparse
import base64
import csv
import ipaddress
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv

BASE_URL = "https://www.virustotal.com/api/v3"
RATE_LIMIT_DELAY = 16
TIMEOUT = 20
HASH_LENGTHS = (32, 40, 64)
CSV_FIELDS = ["ioc", "type", "verdict", "malicious", "suspicious", "total", "details", "error"]
ERRORS = {
    400: "VirusTotal rejected the value as invalid",
    401: "API key is missing or wrong",
    403: "API key is not allowed to do this",
    429: "API quota reached, try again later",
}


def refang(ioc):
    """Undo common defanging, such as hxxp:// and evil[.]com."""
    ioc = ioc.strip().strip("\"'")
    ioc = re.sub(r"^hxxp", "http", ioc, flags=re.I)
    return re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", ioc, flags=re.I).replace("[:]", ":")


def detect_type(ioc):
    """Return ip, hash, url, domain or None."""
    if re.fullmatch(r"[a-fA-F0-9]+", ioc) and len(ioc) in HASH_LENGTHS:
        return "hash"
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        pass
    if re.match(r"https?://", ioc, re.I):
        return "url"
    if re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)\.?", ioc, re.I):
        return "domain"
    return None


def to_domain(value):
    """Reduce a URL to its host name."""
    host = re.sub(r"^https?://", "", value, flags=re.I)
    return re.split(r"[/?#]", host)[0].rsplit("@", 1)[-1].split(":")[0]


def endpoint(kind, ioc):
    if kind == "url":
        return "urls/" + base64.urlsafe_b64encode(ioc.encode()).decode().rstrip("=")
    return {"ip": "ip_addresses/", "hash": "files/", "domain": "domains/"}[kind] + ioc


def verdict(kind, malicious, suspicious):
    """Files need more detections than network indicators before they count as malicious."""
    high = 10 if kind == "hash" else 5
    if malicious >= high:
        return "MALICIOUS"
    if malicious >= 1 or suspicious >= 3:
        return "SUSPICIOUS"
    return "NO DETECTIONS"


def details(kind, attrs):
    """Pick the few fields an analyst needs for each type."""
    if kind == "ip":
        return {"Country": attrs.get("country"), "ASN": attrs.get("asn"), "Owner": attrs.get("as_owner")}
    if kind == "domain":
        categories = sorted(set(attrs.get("categories", {}).values()))[:3]
        return {"Registrar": attrs.get("registrar"), "Categories": ", ".join(categories)}
    if kind == "url":
        return {"Title": attrs.get("title"), "Final URL": attrs.get("last_final_url")}
    first_seen = attrs.get("first_submission_date")
    threat = attrs.get("popular_threat_classification", {})
    return {
        "Name": attrs.get("meaningful_name"),
        "Type": attrs.get("type_description"),
        "Size": f"{attrs['size']:,} bytes" if attrs.get("size") else None,
        "Family": threat.get("suggested_threat_label"),
        "First seen": datetime.fromtimestamp(first_seen, timezone.utc).strftime("%Y-%m-%d") if first_seen else None,
    }


def lookup(session, ioc, kind=None):
    """Look up one indicator and return a result dictionary."""
    ioc = refang(ioc)
    if kind == "domain":
        ioc = to_domain(ioc)
    kind = kind or detect_type(ioc)
    result = {"ioc": ioc, "type": kind, "verdict": "UNCHECKED", "malicious": None,
              "suspicious": None, "total": None, "details": {}, "error": None}
    if kind is None:
        result["error"] = "Not an IP, domain, URL or MD5/SHA-1/SHA-256 hash"
        return result
    try:
        response = session.get(f"{BASE_URL}/{endpoint(kind, ioc)}", timeout=TIMEOUT)
    except requests.RequestException as error:
        result["error"] = f"Request failed: {type(error).__name__}"
        return result

    if response.status_code == 404:
        result["verdict"] = "UNKNOWN"
        result["error"] = "Never seen by VirusTotal, which does not mean it is safe"
        return result
    if response.status_code != 200:
        result["error"] = ERRORS.get(response.status_code, f"HTTP {response.status_code}")
        return result

    attrs = response.json()["data"]["attributes"]
    stats = attrs.get("last_analysis_stats") or {}
    if not stats:
        result["verdict"] = "UNKNOWN"
        result["error"] = "VirusTotal has no analysis for this yet"
        return result
    result["malicious"] = stats.get("malicious", 0)
    result["suspicious"] = stats.get("suspicious", 0)
    result["total"] = sum(stats.values())
    result["verdict"] = verdict(kind, result["malicious"], result["suspicious"])
    result["details"] = {k: v for k, v in details(kind, attrs).items() if v}
    return result


def format_result(result):
    rows = [f"[{result['verdict']}] {result['ioc']} ({result['type'] or 'unrecognised'})"]
    if result["total"] is not None:
        rows.append(f"    Detections : {result['malicious']} malicious, "
                    f"{result['suspicious']} suspicious, {result['total']} engines")
    rows += [f"    {name:<11}: {value}" for name, value in result["details"].items()]
    if result["error"]:
        rows.append(f"    Note       : {result['error']}")
    return "\n".join(rows)


def read_iocs(path):
    """Read one indicator per line, skipping comments and duplicates."""
    with open(path, encoding="utf-8-sig") as handle:
        lines = [line.strip() for line in handle]
    return list(dict.fromkeys(line for line in lines if line and not line.startswith("#")))


def write_csv(path, results):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, CSV_FIELDS)
        writer.writeheader()
        for result in results:
            text = "; ".join(f"{k}: {v}" for k, v in result["details"].items())
            row = {**result, "details": text}
            writer.writerow({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@" and v else v
                             for k, v in row.items()})


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check indicators of compromise against VirusTotal.")
    parser.add_argument("mode", choices=["check", "ip", "hash", "domain", "url", "file"],
                        help="check detects the type for you; file reads one indicator per line")
    parser.add_argument("value", help="the indicator, or the path of the file")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument("--csv", metavar="PATH", help="also save results to a CSV file")
    args = parser.parse_args(argv)

    load_dotenv()
    key = os.getenv("VT_API_KEY")
    if not key:
        parser.error("VT_API_KEY is not set. Copy .env.example to .env and add your key.")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    if args.mode == "file":
        try:
            iocs = read_iocs(args.value)
        except OSError as error:
            parser.error(f"cannot read {args.value}: {error.strerror}")
    else:
        iocs = [args.value]

    kind = None if args.mode in ("check", "file") else args.mode
    results = []
    with requests.Session() as session:
        session.headers.update({"x-apikey": key, "Accept": "application/json"})
        for index, ioc in enumerate(iocs):
            result = lookup(session, ioc, kind)
            results.append(result)
            if not args.json:
                print(format_result(result), flush=True)
            if index < len(iocs) - 1 and result["type"]:
                time.sleep(RATE_LIMIT_DELAY)

    if args.json:
        print(json.dumps(results, indent=2))
    if args.csv:
        write_csv(args.csv, results)
        print(f"Saved {len(results)} results to {args.csv}", file=sys.stderr)
    return 0 if all(r["verdict"] != "UNCHECKED" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
