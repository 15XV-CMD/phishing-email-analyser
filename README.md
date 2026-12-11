# Phishing Email Analyser

A command-line tool that inspects an email (`.eml`) and scores how likely it is to be phishing, explaining every indicator it finds.

## Usage

```bash
python3 phish_analyser.py samples/sample_phish.eml
```

No installs needed: it uses only the Python standard library.

## Checks

- SPF, DKIM and DMARC results
- From / Reply-To / Return-Path mismatches and spoofed display names
- Disguised links, raw IP addresses, URL shorteners, punycode domains
- Urgency and pressure language
- Risky attachments and double file extensions

## Disclaimer

For education and defensive use. Only analyse emails you have received or have permission to examine.
