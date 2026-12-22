# VirusTotal IOC Checker

Looks up IP addresses, domains, URLs and file hashes on VirusTotal from the command line. It works out the type for you and accepts defanged values such as `hxxp://bad[.]site`.

## Setup

Python 3.9 or newer and a free [VirusTotal API key](https://www.virustotal.com/).

```bash
pip install -r requirements.txt
cp .env.example .env
```

Put your key in `.env`. Git ignores that file.

## Usage

```bash
python vt_checker.py check 185.220.101.45
python vt_checker.py check "hxxp://bad[.]site/login"
python vt_checker.py file iocs.txt --csv results.csv
python vt_checker.py check example.com --json
```

`file` reads one indicator per line. To force a type, use `ip`, `domain`, `url` or `hash` in place of `check`.

Two real lookups:

| Indicator | Verdict | Detail |
|---|---|---|
| `185.220.101.45` | MALICIOUS | 13 malicious and 3 suspicious of 92 engines, Germany, ASN 60729 |
| `275a021b...f0fd0f` (the EICAR test file) | MALICIOUS | 65 of 74 engines, first seen 2006-05-22 |

## Good to know

- **UNKNOWN** means VirusTotal has no record. **UNCHECKED** means the lookup failed. Neither means safe.
- The free plan allows 4 lookups a minute, so file mode waits 16 seconds between them.
- Everything you look up is sent to VirusTotal.

## Tests

```bash
python -m unittest
```

The tests use fake responses, so they need no key.

## Author

[Deekshant Dahal](https://deekshantdahal.com.np)
