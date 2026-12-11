"""
Phishing Email Analyser
Usage: python3 phish_analyser.py path/to/email.eml   (or .msg)
       python3 phish_analyser.py email.eml --no-whois   (skip domain age lookups)

Parses an email and flags common phishing indicators, then gives a risk score.
Optional extras (see requirements.txt):
  extract-msg   - read Outlook .msg files
  python-whois  - look up how old sender/link domains are
"""

import sys
import re
import argparse

from domain_checks import check_lookalike, check_domain_age
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from urllib.parse import urlparse

# Words often used to create urgency or pressure
URGENCY_WORDS = [
    "urgent", "immediately", "verify your account", "suspended", "locked",
    "confirm your", "unusual activity", "password expires", "act now",
    "final notice", "within 24 hours", "click here", "update your payment",
]

# Attachment types commonly used to deliver malware
RISKY_EXTENSIONS = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".iso",
                    ".html", ".htm", ".zip", ".rar", ".docm", ".xlsm", ".lnk")

URL_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly")


def load_email(path):
    if path.lower().endswith(".msg"):
        return load_msg(path)
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def load_msg(path):
    """Convert an Outlook .msg file into a standard email message object."""
    try:
        import extract_msg
    except ImportError:
        print("Reading .msg files needs the extract-msg library.")
        print("Install it with:  python3 -m pip install extract-msg")
        sys.exit(1)

    from email.message import EmailMessage

    m = extract_msg.openMsg(path)
    out = EmailMessage(policy=policy.default)

    # Copy the original internet headers (From, Reply-To, Authentication-Results...)
    if m.header is not None:
        for key, value in m.header.items():
            # Body structure headers are rebuilt below, so don't copy the originals
            if key.lower().startswith("content-") or key.lower() == "mime-version":
                continue
            try:
                out[key] = value
            except Exception:
                pass  # skip any malformed header rather than crashing
    if "From" not in out and getattr(m, "sender", None):
        out["From"] = m.sender
    if "Subject" not in out and m.subject:
        out["Subject"] = m.subject

    # Body: plain text, plus HTML if present
    plain = m.body or ""
    html = m.htmlBody or b""
    if isinstance(html, bytes):
        html = html.decode("utf-8", errors="replace")
    out.set_content(plain)
    if html:
        out.add_alternative(html, subtype="html")

    # Attachments: only the filenames matter for our checks
    for att in m.attachments:
        name = getattr(att, "longFilename", None) or getattr(att, "shortFilename", None) or "unnamed"
        data = att.data if isinstance(getattr(att, "data", None), bytes) else b""
        out.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)

    m.close()
    return out


def get_domain(address):
    _, addr = parseaddr(address or "")
    return addr.split("@")[-1].lower() if "@" in addr else ""


def get_body(msg):
    """Return (plain_text, html) bodies."""
    plain, html = "", ""
    for part in msg.walk():
        if part.get_content_maintype() == "multipart" or part.get_filename():
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            continue
        if ctype == "text/plain":
            plain += content
        elif ctype == "text/html":
            html += content
    return plain, html


def check_headers(msg, findings):
    from_dom = get_domain(msg.get("From"))
    reply_dom = get_domain(msg.get("Reply-To"))
    return_dom = get_domain(msg.get("Return-Path"))

    if reply_dom and reply_dom != from_dom:
        findings.append((25, f"Reply-To domain ({reply_dom}) differs from From domain ({from_dom})"))
    if return_dom and return_dom != from_dom:
        findings.append((10, f"Return-Path domain ({return_dom}) differs from From domain ({from_dom})"))

    # Display name pretending to be an address, e.g. "paypal.com <x@evil.com>"
    display, _ = parseaddr(msg.get("From", ""))
    m = re.search(r"[\w.-]+\.(com|co\.uk|org|net)", display.lower())
    if m and m.group(0) not in from_dom:
        findings.append((20, f"Display name mentions '{m.group(0)}' but sender is {from_dom}"))

    # SPF / DKIM / DMARC results added by the receiving mail server
    auth = " ".join(msg.get_all("Authentication-Results", []) or []).lower()
    for mech in ("spf", "dkim", "dmarc"):
        result = re.search(rf"{mech}=(\w+)", auth)
        if result is None:
            findings.append((5, f"No {mech.upper()} result found in headers"))
        elif result.group(1) not in ("pass",):
            findings.append((20, f"{mech.upper()} = {result.group(1)}"))


def check_links(html, plain, from_dom, findings):
    # Links where the visible text shows a different domain to the real href
    for href, text in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.I | re.S):
        text_clean = re.sub(r"<[^>]+>", "", text).strip()
        href_dom = urlparse(href).netloc.lower()
        shown = re.search(r"(?:https?://)?([\w.-]+\.[a-z]{2,})", text_clean.lower())
        if shown and href_dom and shown.group(1) not in href_dom:
            findings.append((30, f"Link text shows '{shown.group(1)}' but goes to '{href_dom}'"))

    urls = set(re.findall(r"https?://[^\s\"'<>]+", html + " " + plain))
    for url in urls:
        dom = urlparse(url).netloc.lower()
        if re.fullmatch(r"[\d.]+(:\d+)?", dom):
            findings.append((25, f"Link uses a raw IP address: {url}"))
        if dom.endswith(URL_SHORTENERS) or dom in URL_SHORTENERS:
            findings.append((10, f"Link uses a URL shortener: {url}"))
        if "xn--" in dom:
            findings.append((25, f"Punycode (possible lookalike) domain: {dom}"))
        if "@" in urlparse(url).netloc:
            findings.append((25, f"URL contains '@' to disguise destination: {url}"))
    return urls


def check_content(text, findings):
    lower = text.lower()
    hits = [w for w in URGENCY_WORDS if w in lower]
    if hits:
        findings.append((min(5 * len(hits), 20), f"Urgency/pressure language: {', '.join(hits)}"))


def check_attachments(msg, findings):
    for part in msg.iter_attachments():
        name = (part.get_filename() or "").lower()
        if name.endswith(RISKY_EXTENSIONS):
            findings.append((30, f"Risky attachment type: {name}"))
        if re.search(r"\.\w{2,4}\.\w{2,4}$", name):
            findings.append((20, f"Double file extension: {name}"))


def check_domains(msg, urls, findings, use_whois=True, max_lookups=5):
    """Lookalike and domain-age checks on the sender and every linked domain."""
    domains = []
    for header in ("From", "Reply-To", "Return-Path"):
        d = get_domain(msg.get(header))
        if d:
            domains.append(d)
    for url in urls:
        host = urlparse(url).netloc.lower().split("@")[-1].split(":")[0]
        if host and not re.fullmatch(r"[\d.]+", host):
            domains.append(host)

    seen = []
    for d in domains:
        if d not in seen:
            seen.append(d)  # keep order, drop duplicates

    for d in seen:
        hit = check_lookalike(d)
        if hit:
            findings.append(hit)

    if use_whois:
        # WHOIS lookups are slow, so only check the first few domains
        for d in seen[:max_lookups]:
            hit = check_domain_age(d)
            if hit:
                findings.append(hit)


def analyse(path, use_whois=True):
    msg = load_email(path)
    findings = []
    plain, html = get_body(msg)
    from_dom = get_domain(msg.get("From"))

    check_headers(msg, findings)
    urls = check_links(html, plain, from_dom, findings)
    check_content(plain + " " + re.sub(r"<[^>]+>", " ", html), findings)
    check_attachments(msg, findings)
    check_domains(msg, urls, findings, use_whois)

    # The same issue can be found twice (e.g. From and Return-Path share a domain)
    findings = list(dict.fromkeys(findings))

    score = min(sum(points for points, _ in findings), 100)
    verdict = "HIGH RISK" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOW RISK"

    print("=" * 60)
    print(f"From:    {msg.get('From')}")
    print(f"Subject: {msg.get('Subject')}")
    print(f"Links found: {len(urls)}")
    print("-" * 60)
    for points, reason in sorted(findings, reverse=True):
        print(f"[+{points:>2}] {reason}")
    if not findings:
        print("No indicators found.")
    print("-" * 60)
    print(f"Risk score: {score}/100  ->  {verdict}")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Score an email for phishing indicators.")
    parser.add_argument("email", help="path to a .eml or .msg file")
    parser.add_argument("--no-whois", action="store_true",
                        help="skip domain age lookups (faster, works offline)")
    args = parser.parse_args()
    analyse(args.email, use_whois=not args.no_whois)
