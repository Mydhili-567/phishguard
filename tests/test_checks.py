from backend.scoring import analyze


def scan(text):
    return analyze(text, use_network=False)


def test_obvious_phishing_is_high_risk():
    r = scan("Your account is suspended! Verify now: http://secure-bank-kyc-update.top/verify")
    assert r["level"] == "high"


def test_leetspeak_brand_imitation():
    r = scan("http://paypa1-login.xyz/signin")
    assert r["level"] == "high"
    assert any("imitate" in x.lower() or "look-alike" in x.lower() for x in r["reasons"])


def test_ip_address_url_flagged():
    r = scan("http://192.168.10.5/login")
    assert r["score"] >= 30


def test_real_brand_domain_is_low_risk():
    assert scan("https://www.google.com/")["level"] == "low"
    assert scan("https://www.paypal.com/signin")["level"] == "low"


def test_no_link_gives_helpful_message():
    r = scan("hello there")
    assert r["score"] == 0


def test_score_is_capped_at_100():
    r = scan("URGENT act now verify now http://paypa1.com@192.168.1.1/login")
    assert r["score"] <= 100
