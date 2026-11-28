#!/usr/bin/env python3
"""Phishing triage: analyse a .eml file and produce an explainable risk score."""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
RISKY_EXTENSIONS = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".iso",
                    ".img", ".lnk", ".hta", ".html", ".htm", ".docm", ".xlsm", ".zip"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "rb.gy"}
URGENT_PHRASES = ("urgent", "immediately", "verify your account", "suspended",
                  "within 24 hours", "password will expire")
INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
MAX_LOOKUPS = 8


# ---------- parsing ----------

class LinkParser(HTMLParser):
    """Collects links from HTML, with the text the reader sees for each one."""

    def __init__(self):
        super().__init__()
        self.links = []  # [href, visible_text]
        self._open = None

    def handle_starttag(self, tag, attrs):
        if tag in ("a", "area", "form"):
            attrs = dict(attrs)
            href = (attrs.get("href") or attrs.get("action") or "").strip()
            if href.lower().startswith(("http://", "https://")):
                self.links.append([href, ""])
                if tag == "a":
                    self._open = self.links[-1]

    def handle_data(self, data):
        if self._open is not None:
            self._open[1] += data

    def handle_endtag(self, tag):
        if tag == "a":
            self._open = None


def hostname(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def domain_of(header_value):
    address = parseaddr(str(header_value or ""))[1]
    return address.rsplit("@", 1)[1].lower() if "@" in address else ""


def auth_results(msg):
    """Read SPF/DKIM/DMARC from the TOPMOST Authentication-Results header.

    Lower copies can be forged by the sender, so they are ignored. This reads the
    receiving server's verdict; it does not re-verify the signatures itself.
    """
    headers = msg.get_all("Authentication-Results") or []
    top = str(headers[0]) if headers else ""
    results = {}
    for name in ("spf", "dkim", "dmarc"):
        found = re.findall(rf"\b{name}\s*=\s*(\w+)", top, re.IGNORECASE)
        found = [value.lower() for value in found]
        # Several DKIM signatures can exist: one passing signature counts as a pass.
        results[name] = "pass" if "pass" in found else (found[0] if found else "missing")
    return results


def origin_ip(msg):
    """First non-internal IP in the Received chain, reading from the newest hop."""
    for header in msg.get_all("Received") or []:
        from_part = re.split(r"\sby\s", str(header), maxsplit=1)[0]
        for candidate in re.findall(r"\[(?:IPv6:)?([0-9a-fA-F:.]+)\]", from_part):
            try:
                ip = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not any(ip in net for net in INTERNAL_NETWORKS):
                return str(ip)
    return None


def parse_email(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    urls, mismatched, attachments, text = [], [], [], []

    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        filename = part.get_filename()
        content_type = part.get_content_type()
        if filename or part.get_content_disposition() == "attachment":
            attachments.append({
                "filename": filename or "(unnamed)",
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        if content_type not in ("text/plain", "text/html"):
            continue
        try:
            body = payload.decode(part.get_content_charset() or "utf-8", "replace")
        except LookupError:  # unknown charset name
            body = payload.decode("utf-8", "replace")
        text.append(body)
        if content_type == "text/html":
            parser = LinkParser()
            parser.feed(body)
            for href, shown in parser.links:
                urls.append(href)
                shown_url = re.search(r"(?:https?://|www\.)[^\s<]+", shown)
                if shown_url:
                    target = shown_url.group()
                    if not target.lower().startswith("http"):
                        target = "http://" + target
                    if hostname(target) != hostname(href):
                        mismatched.append({"shown": target, "actual": href})
        else:
            urls.extend(u.rstrip(".,;:!?") for u in URL_RE.findall(body))

    return {
        "subject": str(msg.get("Subject", "")),
        "from": str(msg.get("From", "")),
        "from_domain": domain_of(msg.get("From")),
        "reply_to_domain": domain_of(msg.get("Reply-To")),
        "auth": auth_results(msg),
        "origin_ip": origin_ip(msg),
        "urls": list(dict.fromkeys(urls)),  # de-duplicate, keep order
        "mismatched_links": mismatched,
        "attachments": attachments,
        "body": " ".join(text),
    }


# ---------- threat intelligence ----------

def get_json(url, headers):
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


class VirusTotal:
    """Lookups only: nothing is uploaded or submitted for scanning."""

    def __init__(self, key):
        self.key = key
        self._last = 0.0

    def _lookup(self, path):
        wait = 16 - (time.monotonic() - self._last)  # free tier: 4 requests/minute
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        try:
            data = get_json("https://www.virustotal.com/api/v3/" + path, {"x-apikey": self.key})
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {"status": "found", "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0)}
        except urllib.error.HTTPError as error:
            return {"status": "not found" if error.code == 404 else f"error {error.code}"}
        except (OSError, ValueError, KeyError) as error:
            return {"status": f"error: {type(error).__name__}"}

    def url(self, url):
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        return self._lookup("urls/" + url_id)

    def file(self, sha256):
        return self._lookup("files/" + sha256)


def check_ip(ip, key):
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    try:
        data = get_json("https://api.abuseipdb.com/api/v2/check?" + query,
                        {"Key": key, "Accept": "application/json"})["data"]
        return {"status": "found", "abuse_score": data["abuseConfidenceScore"],
                "reports": data["totalReports"]}
    except urllib.error.HTTPError as error:
        return {"status": f"error {error.code}"}
    except (OSError, ValueError, KeyError) as error:
        return {"status": f"error: {type(error).__name__}"}


def enrich(report, vt_key=None, abuse_key=None):
    intel = {"urls": {}, "files": {}, "ip": None, "notes": []}
    if vt_key:
        vt = VirusTotal(vt_key)
        for url in report["urls"][:MAX_LOOKUPS]:
            intel["urls"][url] = vt.url(url)
        for item in report["attachments"][:MAX_LOOKUPS]:
            intel["files"][item["sha256"]] = vt.file(item["sha256"])
        if max(len(report["urls"]), len(report["attachments"])) > MAX_LOOKUPS:
            intel["notes"].append(f"Only the first {MAX_LOOKUPS} URLs/files were looked up.")
    else:
        intel["notes"].append("VirusTotal lookups skipped (no API key or --offline).")
    if abuse_key and report["origin_ip"]:
        intel["ip"] = check_ip(report["origin_ip"], abuse_key)
    elif not abuse_key:
        intel["notes"].append("AbuseIPDB lookup skipped (no API key or --offline).")

    results = list(intel["urls"].values()) + list(intel["files"].values())
    results += [intel["ip"]] if intel["ip"] else []
    if any(r["status"].startswith("error") for r in results):
        intel["notes"].append("Some lookups failed, so the score may be too low.")
    return intel


# ---------- scoring ----------

def score(report, intel):
    """Return (score 0-100, verdict, reasons). Every point has a stated reason."""
    reasons = []

    def add(points, why):
        reasons.append({"points": points, "reason": why})

    for name, points in (("spf", 15), ("dkim", 15), ("dmarc", 20)):
        result = report["auth"][name]
        if result in ("fail", "softfail", "permerror"):
            add(points, f"{name.upper()} result is {result}")
    if report["reply_to_domain"] and report["reply_to_domain"] != report["from_domain"]:
        add(10, "Reply-To domain differs from From domain")
    if report["mismatched_links"]:
        add(20, "A link shows one domain but goes to another")

    hosts = [hostname(u) for u in report["urls"]]
    if any(re.fullmatch(r"[\d.]+", h) or ":" in h for h in hosts):
        add(15, "A URL uses a raw IP address")
    if any(h in SHORTENERS for h in hosts):
        add(5, "A URL uses a link shortener")
    if any("xn--" in h for h in hosts):
        add(10, "A URL uses a punycode (look-alike) domain")
    if any(Path(a["filename"].lower()).suffix in RISKY_EXTENSIONS for a in report["attachments"]):
        add(20, "Attachment has a risky file type")

    content = (report["subject"] + " " + report["body"]).lower()
    if any(phrase in content for phrase in URGENT_PHRASES):
        add(10, "Uses urgent or account-threat language")

    for label, group in (("a URL", intel["urls"]), ("an attachment", intel["files"])):
        if any(r.get("malicious", 0) >= 3 for r in group.values()):
            add(50, f"VirusTotal: 3+ engines flag {label} as malicious")
        elif any(r.get("malicious", 0) or r.get("suspicious", 0) for r in group.values()):
            add(20, f"VirusTotal: some engines flag {label}")
    abuse = (intel["ip"] or {}).get("abuse_score", 0)
    if abuse >= 75:
        add(30, f"AbuseIPDB confidence for sending IP is {abuse}%")
    elif abuse >= 25:
        add(15, f"AbuseIPDB confidence for sending IP is {abuse}%")

    total = min(100, sum(r["points"] for r in reasons))
    verdict = "HIGH RISK" if total >= 60 else "SUSPICIOUS" if total >= 30 else "LOW RISK"
    return total, verdict, reasons


# ---------- output ----------

def defang(text):
    return re.sub(r"(?i)http", "hxxp", text).replace(".", "[.]")


def clean(text):
    """Make attacker-controlled text safe to print in a terminal or Markdown."""
    return "".join(c if c.isprintable() else " " for c in str(text)).replace("`", "'")


def safe(text):
    return "`" + defang(clean(text)) + "`"


def describe(result):
    if not result:
        return "not checked"
    if "malicious" in result:
        return f"{result['malicious']} malicious, {result['suspicious']} suspicious"
    if "abuse_score" in result:
        return f"abuse confidence {result['abuse_score']}%, {result['reports']} reports"
    return result["status"]


def to_markdown(name, report, intel, total, verdict, reasons):
    lines = [f"# Phishing triage: {clean(name)}", "",
             f"**Verdict: {verdict} ({total}/100)**", "",
             f"- Subject: {safe(report['subject'])}",
             f"- From: {safe(report['from'])}",
             "- Authentication: " + ", ".join(
                 f"{k.upper()}={v}" for k, v in report["auth"].items()),
             f"- Sending IP: {safe(report['origin_ip'] or 'unknown')} ({describe(intel['ip'])})",
             "", "## Why this score"]
    lines += [f"- +{r['points']} {r['reason']}" for r in reasons] or ["- No indicators matched."]
    lines += ["", "## URLs"]
    lines += [f"- {safe(u)} ({describe(intel['urls'].get(u))})" for u in report["urls"]] or ["- None"]
    lines += ["", "## Attachments"]
    lines += [f"- {safe(a['filename'])}, {a['size']} bytes, SHA-256 `{a['sha256']}` "
              f"({describe(intel['files'].get(a['sha256']))})"
              for a in report["attachments"]] or ["- None"]
    if intel["notes"]:
        lines += ["", "## Limitations"] + [f"- {n}" for n in intel["notes"]]
    return "\n".join(lines) + "\n"


def load_env(path=".env"):
    if os.path.exists(path):
        for line in Path(path).read_text().splitlines():
            key, separator, value = line.partition("=")
            if separator and not key.strip().startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Triage a suspicious .eml file.")
    parser.add_argument("eml", help="path to the .eml file")
    parser.add_argument("--offline", action="store_true", help="skip all API lookups")
    parser.add_argument("--out", default="reports", help="report folder (default: reports)")
    args = parser.parse_args(argv)

    load_env()
    path = Path(args.eml)
    if not path.is_file():
        parser.error(f"file not found: {path}")

    report = parse_email(path.read_bytes())
    intel = enrich(report,
                   None if args.offline else os.getenv("VT_API_KEY"),
                   None if args.offline else os.getenv("ABUSEIPDB_API_KEY"))
    total, verdict, reasons = score(report, intel)
    markdown = to_markdown(path.name, report, intel, total, verdict, reasons)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{path.stem}.md").write_text(markdown, encoding="utf-8")
    data = {k: v for k, v in report.items() if k != "body"}
    data.update(intel=intel, score=total, verdict=verdict, reasons=reasons)
    (out / f"{path.stem}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    print(markdown)
    print(f"Saved reports to {out}/")


if __name__ == "__main__":
    sys.exit(main())
