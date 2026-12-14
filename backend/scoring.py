"""Combine findings into a 0-100 risk score with a label and advice."""
from .checks import (Finding, check_domain_age, check_message, check_redirects,
                     check_url, extract_urls)


def level_for(score: int) -> str:
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


ADVICE = {
    "high": "Do not click or enter any details. Delete the message. If it claims to be your bank or a service, open the official app or type the address yourself.",
    "medium": "Be careful. Don't enter passwords or payment details. Confirm the sender through an official channel first.",
    "low": "No strong warning signs found, but stay alert. No tool can guarantee a link is safe.",
}


def analyze(text: str, use_network: bool = True) -> dict:
    urls = extract_urls(text)
    findings: list[Finding] = check_message(text)

    for url in urls[:3]:  # cap work per request
        findings += check_url(url)
        if use_network:
            findings += check_domain_age(url)
            findings += check_redirects(url)

    if not urls and not findings:
        return {"score": 0, "level": "low", "urls": [], "reasons": ["No link found in the text."],
                "advice": "Paste a link or a message containing a link to scan it."}

    score = min(100, sum(f.points for f in findings))
    level = level_for(score)
    reasons = [f.reason for f in sorted(findings, key=lambda f: -f.points)]
    if not reasons:
        reasons = ["No common phishing signs detected."]
    return {"score": score, "level": level, "urls": urls[:3], "reasons": reasons, "advice": ADVICE[level]}
