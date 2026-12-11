# Phishing Email Analyser

A command-line tool that inspects an email (`.eml` or Outlook `.msg`) and scores how likely it is to be phishing, explaining every indicator it finds.

##Motivation
I built this to gain hands-on experience with cybersecurity. Phishing is one of the most common ways for an attack to start, so I wanted to understand how attackers trick people and how to spot it. The tool looks at the things a phishing email tries to hide, like fake sender addresses, links that go somewhere different to what they show, and lookalike domains such as "rnicrosoft.com".

```
============================================================
From:    "Microsoft 365" <no-reply@rnicrosoft-account.com>
Subject: Your mailbox storage is almost full
Links found: 2
------------------------------------------------------------
[+35] 'micros0ft.com' looks like microsoft (microsoft.com) - possible typosquat
[+35] 'login.microsoftonline.com.storage-upgrade.net' disguises itself as microsoft - real domain is storage-upgrade.net
[+20] 'rnicrosoft-account.com' contains 'microsoft' but is not an official microsoft domain
------------------------------------------------------------
Risk score: 90/100  ->  HIGH RISK
============================================================
```

## Features

| Area | Checks |
|------|--------|
| **Email authentication** | SPF, DKIM and DMARC results from the receiving server |
| **Sender spoofing** | From / Reply-To / Return-Path mismatches; display names impersonating a brand |
| **Links** | Link text that shows a different site to its real destination; raw IP addresses; URL shorteners; punycode (`xn--`) domains; `@` tricks in URLs |
| **Lookalike domains** | Typosquats (`paypa1.com`, `rnicrosoft.com`), brand names hidden in other domains (`secure-hmrc.xyz`) and genuine domains used as a disguise (`paypal.com.login-check.net`) |
| **Domain age** | WHOIS lookup - domains registered in the last 30 / 180 days are flagged |
| **Content** | Urgency and pressure language |
| **Attachments** | Risky file types and double extensions (`invoice.pdf.exe`) |

## Installation

Requires Python 3.9+.

```bash
git clone https://github.com/<your-username>/phishing-email-analyser.git
cd phishing-email-analyser
python3 -m pip install -r requirements.txt
```

The core checks use only the Python standard library. `extract-msg` is needed for Outlook `.msg` files and `python-whois` for domain age; without them those features are skipped.

## Usage

```bash
python3 phish_analyser.py samples/sample_phish.eml
python3 phish_analyser.py suspicious.msg
python3 phish_analyser.py email.eml --no-whois     # faster, works offline
```

To get an email as a file: in Apple Mail use **File → Save As → Raw Message Source**; in Outlook on the web or Gmail use the **⋯ → Download** option.

## How scoring works

Each indicator adds points (shown as `[+NN]`), capped at 100:

| Score | Verdict |
|-------|---------|
| 0-29 | LOW RISK |
| 30-59 | SUSPICIOUS |
| 60-100 | HIGH RISK |

Weights reflect how strongly each indicator suggests phishing on its own - e.g. a link disguised as another site (+30) is much stronger evidence than urgent wording (+5 per phrase).

## Lookalike detection

1. Reduce the domain to its registrable part (`secure.login.paypal.co.uk` → `paypal.co.uk`).
2. Skip it if it's a known genuine domain.
3. Undo common character swaps (`rn`→`m`, `0`→`o`, `1`→`l`, ...).
4. Compare against a list of commonly impersonated brands using **Levenshtein edit distance**, plus checks for brand names hidden inside or in front of another domain.

Short brand names (≤4 letters) require an exact look-alike match to avoid false positives such as `dhs.gov` → `dhl`.

## Sample emails

`samples/` contains three hand-made test emails (no real personal data):

| File | Expected result |
|------|-----------------|
| `legitimate.eml` | LOW RISK |
| `lookalike_microsoft.eml` | HIGH RISK - passes SPF/DKIM/DMARC but uses lookalike domains |
| `sample_phish.eml` | HIGH RISK - many classic indicators |

`lookalike_microsoft.eml` shows why authentication checks alone aren't enough: an attacker who owns `rnicrosoft-account.com` can set up SPF and DKIM for it perfectly.

## Limitations

- **Rule-based**: it can't judge the meaning of the text, so a well-written phishing email from a compromised genuine account may score low.
- **Brand-name matching causes some false positives** (`applebees.com` contains "apple"), so that check carries a lower score.
- **Brand list is manual** and only covers the brands in `domain_checks.py`.
- **Domain age is unavailable for some registries** (e.g. many `.uk` domains don't publish creation dates over WHOIS).
- **Image-only emails** and malicious content inside attachments are not analysed.
- **`.msg` files may not keep the original headers**, which hides SPF/DKIM/DMARC results.

## Roadmap

- [ ] Machine-learning text classifier, evaluated against the rule-based score
- [ ] Threat intelligence lookups (URLhaus, PhishTank, VirusTotal)
- [ ] Macro detection in Office attachments (`oletools`)
- [ ] Web interface (Streamlit)
- [ ] Batch mode with CSV/HTML reports

## Disclaimer
Built for learning and defensive use. Only to be run  on emails you've received yourself.