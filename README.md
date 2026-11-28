# Phishing Triage Tool

A command-line tool that analyses a suspicious `.eml` file and produces an explainable risk score.

## Features
- Reads SPF, DKIM and DMARC results from the `Authentication-Results` header
- Extracts URLs, flags links whose visible address differs from the real one
- Hashes attachments (SHA-256) without opening or running them
- Looks up URLs and file hashes on VirusTotal, and the sending IP on AbuseIPDB
- Saves Markdown and JSON reports, with URLs defanged in the Markdown
- No third-party packages (Python 3.9+)

## Quick start
```bash
python3 triage.py samples/phishing.eml --offline
python3 triage.py samples/legitimate.eml --offline
```

## API keys (optional)
1. Create free accounts at VirusTotal and AbuseIPDB and copy your API keys.
2. `cp .env.example .env` and paste the keys into `.env`.
3. Run without `--offline`.

The VirusTotal free tier allows 4 requests a minute and 500 a day, so lookups are spaced out.
Its terms do not allow use in commercial products or services.

## Scoring
Points are added per indicator and capped at 100. 60+ is HIGH RISK, 30-59 is SUSPICIOUS,
below 30 is LOW RISK. The weights are hand-picked heuristics, not tuned on a dataset.

## Tests
```bash
python3 -m unittest discover -s tests -t . -v
```

## Limitations
- Does not detonate URLs or attachments in a sandbox; it only looks up existing reputation.
- Trusts the top `Authentication-Results` header and does not re-verify signatures. Check that
  your own mail server added it.
- Does not look inside archives or attached emails.
- LOW RISK does not mean safe.

## Privacy
URLs, file hashes and the sending IP are sent to the lookup services (files are not uploaded).
URLs can contain personal tokens, so use `--offline` for sensitive mail. Never commit real emails.

## Roadmap
- Sandbox detonation (for example urlscan.io)
- Look-alike domain detection
- Simple web interface
