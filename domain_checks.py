"""
Domain-based phishing checks:
  1. Lookalike (typosquatting) detection against well-known brands
  2. Domain age lookup via WHOIS (newly registered domains are a red flag)
"""

import logging
import socket
from datetime import datetime, timezone

# python-whois logs connection errors to the screen; we handle failures ourselves
logging.getLogger("whois").setLevel(logging.CRITICAL)

# Brands commonly impersonated in phishing, mapped to their genuine domains.
# Add more as you find them in real phishing samples.
BRANDS = {
    "paypal": ["paypal.com", "paypal.co.uk"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.co.uk"],
    "google": ["google.com", "gmail.com"],
    "netflix": ["netflix.com"],
    "hmrc": ["hmrc.gov.uk", "gov.uk"],
    "royalmail": ["royalmail.com"],
    "dhl": ["dhl.com", "dhl.co.uk"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "hsbc": ["hsbc.co.uk", "hsbc.com"],
    "lloyds": ["lloydsbank.com", "lloydsbank.co.uk"],
    "natwest": ["natwest.com"],
    "santander": ["santander.co.uk"],
    "linkedin": ["linkedin.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "britishairways": ["britishairways.com", "ba.com"],
}

# Second-level suffixes, so "paypal.co.uk" is treated as one registrable domain
MULTI_PART_SUFFIXES = ("co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "co.jp")

# Characters attackers swap in because they look alike
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"),
              ("5", "s"), ("@", "a"), ("$", "s")]


def registrable_domain(host):
    """'secure.login.paypal.co.uk' -> 'paypal.co.uk'"""
    host = host.lower().strip(".").split(":")[0]
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_label(domain):
    """'paypal.co.uk' -> 'paypal' (the part a person actually reads)"""
    return registrable_domain(domain).split(".")[0]


def normalise(text):
    """Undo common look-alike swaps and remove separators: 'paypa1-secure' -> 'paypalsecure'"""
    text = text.lower()
    for fake, real in HOMOGLYPHS:
        text = text.replace(fake, real)
    return text.replace("-", "").replace("_", "")


def levenshtein(a, b):
    """Number of single-character edits needed to turn a into b."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1,          # deletion
                               current[j - 1] + 1,       # insertion
                               previous[j - 1] + (ca != cb)))  # substitution
        previous = current
    return previous[-1]


def is_genuine(domain):
    reg = registrable_domain(domain)
    return any(reg == d for domains in BRANDS.values() for d in domains)


def check_lookalike(domain):
    """
    Return (points, reason) if the domain imitates a known brand, else None.
    Catches three tricks:
      - typos / swaps:        paypa1.com, rnicrosoft.com, amaz0n.co.uk
      - brand plus extra:     paypal-security-alert.com, secure-hmrc.xyz
      - brand as subdomain:   paypal.com.login-check.net
    """
    if not domain or is_genuine(domain):
        return None

    host = domain.lower()
    reg = registrable_domain(host)
    label = domain_label(host)
    norm = normalise(label)

    for brand, genuine in BRANDS.items():
        # A genuine domain used as a prefix of someone else's domain:
        # login.microsoftonline.com.storage-upgrade.net -> really storage-upgrade.net
        subdomain_part = host[: -len(reg)] if host != reg else ""
        if any(g in subdomain_part for g in genuine) or (brand + ".") in subdomain_part:
            return (35, f"'{host}' disguises itself as {brand} - real domain is {reg}")

        # Brand name hidden inside a longer domain
        if brand in norm and norm != brand:
            # Lower score: this can hit real sites (e.g. applebees.com, dhlparcel.nl)
            return (20, f"'{reg}' contains '{brand}' but is not an official {brand} domain")

        # Very close spelling. Short names need an exact look-alike match,
        # otherwise real domains like 'dhs.gov' would be flagged as 'dhl'.
        distance = levenshtein(norm, brand)
        max_edits = 0 if len(brand) <= 4 else 1 if len(brand) <= 6 else 2
        if norm == brand or 0 < distance <= max_edits:
            return (35, f"'{reg}' looks like {brand} ({genuine[0]}) - possible typosquat")
    return None


# ---------------- Domain age (WHOIS) ----------------

_age_cache = {}


def domain_age_days(domain, timeout=5):
    """
    Look up how many days ago a domain was registered.
    Returns an int, or None if the lookup isn't possible (no library, no internet,
    or the registry doesn't publish a creation date - e.g. many .uk domains).
    """
    reg = registrable_domain(domain)
    if reg in _age_cache:
        return _age_cache[reg]

    age = None
    try:
        import whois  # from the python-whois package
        socket.setdefaulttimeout(timeout)
        created = whois.whois(reg).creation_date
        if isinstance(created, list):  # some registries return several dates
            created = min(c for c in created if c)
        if created:
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - created).days
    except Exception:
        age = None  # treat any failure as "unknown", never crash the scan

    _age_cache[reg] = age
    return age


def check_domain_age(domain):
    """Return (points, reason) for young domains, else None."""
    if not domain or is_genuine(domain):
        return None
    age = domain_age_days(domain)
    if age is None:
        return None
    reg = registrable_domain(domain)
    if age < 30:
        return (30, f"{reg} was registered only {age} days ago")
    if age < 180:
        return (15, f"{reg} is fairly new ({age} days old)")
    return None
