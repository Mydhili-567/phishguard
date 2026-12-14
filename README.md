# PhishGuard

**Explainable phishing detection: paste a link or message, get a risk score with plain-language reasons.**

Most link checkers only say "safe" or "unsafe". PhishGuard tells you *why*, so people learn to spot the next scam themselves.

Built for the *Open Innovation in Cybersecurity* hackathon (Round 1 MVP).

## The problem

Phishing links spread through SMS, WhatsApp and email faster than blocklists can catch them. Most people can't tell a fake bank or delivery link from a real one, and existing tools give no explanation, so users never improve.

## Features

- Risk score from 0 to 100 with a LOW / MEDIUM / HIGH label
- Plain-language reasons for every score
- Detects:
  - Brand imitation and look-alike characters (e.g. `paypa1`)
  - Raw IP addresses, `@` tricks, punycode domains
  - Suspicious endings (`.top`, `.xyz` and similar), hyphen-stuffed and over-long domains
  - Domain age (WHOIS) and long redirect chains
  - Urgent or scam wording in the message
- Simple web page plus a JSON API
- Works offline for most checks; network checks fail safely

## Quick start

```bash
git clone https://github.com/Mydhili-567/phishguard.git
cd phishguard
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn backend.main:app --reload
```

Open http://127.0.0.1:8000 and paste a link or message.

### API

```bash
curl -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"text": "Account suspended! Verify now: http://secure-bank-kyc-update.top/verify"}'
```

Response:

```json
{
  "score": 65,
  "level": "high",
  "urls": ["http://secure-bank-kyc-update.top/verify"],
  "reasons": ["Uses pressure or scam wording: ...", "..."],
  "advice": "Do not click or enter any details. ..."
}
```

### Run the tests

```bash
python -m pytest
```

## Project structure

```
backend/    FastAPI app, detection checks, scoring
frontend/   Single-page web UI
tests/      Sample phishing and safe URLs
```

## Tech stack

Python, FastAPI, vanilla HTML/JS frontend, python-whois, requests, pytest.

## Roadmap

- [x] Rule-based detection with explanations (this MVP)
- [ ] Browser extension (Chrome, Manifest V3)
- [ ] Machine-learning model trained on public phishing datasets
- [ ] QR code scanning
- [ ] Community-reported threats and multi-language support

## Limitations

PhishGuard is a learning and awareness tool. It can miss threats and can flag safe sites, so never treat a low score as a guarantee.

## License

MIT
