"""Detection checks for PhishGuard.

Each check returns a list of Finding objects: how many risk points it adds and a
plain-language reason shown to the user.
"""
import re
from dataclasses import dataclass
from urllib.parse import urlparse

# Well-known brands and their real domains (small sample for the MVP).
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "netflix": "netflix.com",
    "whatsapp": "whatsapp.com",
    "paytm": "paytm.com",
    "flipkart": "flipkart.com",
    "hdfcbank": "hdfcbank.com",
    "icicibank": "icicibank.com",
    "sbi": "sbi.co.in",
}

SUSPICIOUS_TLDS = {"top", "xyz", "click", "zip", "work", "loan", "gq", "tk", "ml", "cf", "ga", "support", "rest", "monster"}
TWO_PART_TLDS = {"co.uk", "co.in", "com.au", "co.jp", "com.br", "org.uk", "gov.in", "ac.in"}
SENSITIVE_WORDS = {"login", "signin", "verify", "update", "secure", "account", "kyc", "password", "wallet", "bank", "confirm"}
URGENT_PHRASES = [
    "act now", "immediately", "urgent", "suspended", "verify now", "account suspended",
    "account will be blocked", "account has been locked", "within 24 hours",
    "final notice", "click here", "claim your", "you have won", "limited time",
    "confirm your identity", "update your kyc",
]
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "4": "a"})
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)


@dataclass
class Finding:
    points: int
    reason: str


def extract_urls(text: str) -> list[str]:
    """Pull URLs out of free text. A bare domain like 'evil.top/login' is also accepted."""
    urls = [u.rstrip(".,);]") for u in URL_RE.findall(text)]
    if not urls:
        bare = re.fullmatch(r"\s*([a-z0-9.-]+\.[a-z]{2,}(?:/\S*)?)\s*", text, re.IGNORECASE)
        if bare:
            urls = [bare.group(1)]
    return urls


def normalize(url: str) -> str:
    return url if re.match(r"^https?://", url, re.IGNORECASE) else "http://" + url


def registered_domain(host: str) -> str:
    labels = host.lower().split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()


def check_url(url: str) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(normalize(url))
    host = (parsed.hostname or "").lower()
    if not host:
        return [Finding(20, "The link is malformed and has no valid domain")]

    reg = registered_domain(host)
    labels = host.split(".")
    tld = labels[-1]
    brand_hit = None

    # Raw IP address instead of a domain name
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        findings.append(Finding(30, "Uses a raw IP address instead of a real domain name"))

    # '@' trick: everything before it is ignored by browsers
    if "@" in parsed.netloc:
        findings.append(Finding(25, "Contains '@', a trick used to hide the real destination"))

    # Not HTTPS
    if parsed.scheme == "http":
        findings.append(Finding(10, "Does not use encrypted HTTPS"))

    # Punycode (look-alike unicode characters)
    if "xn--" in host:
        findings.append(Finding(20, "Uses look-alike international characters (punycode) to imitate another site"))

    # Brand impersonation: brand name inside a domain that isn't the brand's real domain
    host_norm = host.translate(LEET)
    for brand, real in BRANDS.items():
        if reg == real:
            continue
        if brand in host_norm:
            brand_hit = brand
            if brand in host:
                findings.append(Finding(30, f"Imitates {brand.title()}, but the real site is {real}"))
            else:
                findings.append(Finding(35, f"Swaps look-alike characters to imitate {brand.title()} (real site: {real})"))
            break

    # Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        findings.append(Finding(15, f"Uses the '.{tld}' ending, which is common in scam sites"))

    # Too many subdomains
    if len(labels) - len(reg.split(".")) >= 3:
        findings.append(Finding(10, "Has an unusually long chain of subdomains"))

    # Hyphen-heavy domain
    if reg.split(".")[0].count("-") >= 2:
        findings.append(Finding(10, "Domain name is stuffed with hyphens"))

    # Sensitive words on a domain that isn't a known brand's real site
    words = [w for w in SENSITIVE_WORDS if w in (host + parsed.path).lower()]
    if words and reg not in BRANDS.values():
        findings.append(Finding(10, f"Asks for sensitive action in the link ({', '.join(sorted(words)[:3])})"))

    # Very long URL
    if len(url) > 75:
        findings.append(Finding(5, "The link is unusually long, which can hide the real destination"))

    return findings


def check_domain_age(url: str) -> list[Finding]:
    """Optional network check. Fails silently if WHOIS is unavailable."""
    try:
        import datetime
        import whois  # python-whois

        host = urlparse(normalize(url)).hostname or ""
        created = whois.whois(registered_domain(host)).creation_date
        if isinstance(created, list):
            created = created[0]
        if created:
            age = (datetime.datetime.now() - created.replace(tzinfo=None)).days
            if age < 30:
                return [Finding(25, f"Domain was registered only {max(age, 0)} days ago")]
            if age < 180:
                return [Finding(10, f"Domain is fairly new ({age} days old)")]
    except Exception:
        pass
    return []


def check_redirects(url: str) -> list[Finding]:
    """Optional network check. Fails silently if the site can't be reached."""
    try:
        import requests

        r = requests.get(normalize(url), allow_redirects=True, timeout=4, stream=True,
                         headers={"User-Agent": "PhishGuard/0.1"})
        hops = len(r.history)
        r.close()
        if hops >= 3:
            return [Finding(15, f"Passes through {hops} redirects before reaching the final page")]
    except Exception:
        pass
    return []


def check_message(text: str) -> list[Finding]:
    """Look for pressure and scam wording in the surrounding message."""
    lowered = text.lower()
    hits = [p for p in URGENT_PHRASES if p in lowered]
    if not hits:
        return []
    points = min(25, 10 * len(hits))
    shown = ", ".join(f"\u201c{h}\u201d" for h in hits[:3])
    return [Finding(points, f"Uses pressure or scam wording: {shown}")]
