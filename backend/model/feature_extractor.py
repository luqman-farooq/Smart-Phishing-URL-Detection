from urllib.parse import urlparse

def extract_features(url: str):
    """Extract numeric features used by the ML model."""
    parsed = urlparse(url)

    url_length = len(url)
    dot_count = url.count(".")
    dash_count = url.count("-")
    at_count = url.count("@")
    has_https = 1 if url.startswith("https://") else 0
    has_ip = 1 if parsed.netloc.replace(".", "").isdigit() else 0
    path_length = len(parsed.path)
    query_length = len(parsed.query)

    return [
        url_length,
        dot_count,
        dash_count,
        at_count,
        has_https,
        has_ip,
        path_length,
        query_length,
    ]


def explain_features(url: str):
    """Return a human-readable explanation of why the URL might be suspicious."""
    parsed = urlparse(url)
    reasons = []

    if len(url) > 100:
        reasons.append("The URL is unusually long.")

    if url.count("@") > 0:
        reasons.append("The URL contains '@', which is commonly seen in phishing attempts.")

    if url.count("-") > 3:
        reasons.append("Excessive use of '-' detected.")

    if not url.startswith("https://"):
        reasons.append("The website is not using HTTPS.")

    if parsed.netloc.replace(".", "").isdigit():
        reasons.append("The URL contains an IP address instead of a domain name.")

    suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq"]
    if any(parsed.netloc.endswith(tld) for tld in suspicious_tlds):
        reasons.append("The domain uses a suspicious or high-risk TLD.")

    if len(parsed.query) > 50:
        reasons.append("The URL contains unusually long query parameters.")

    if not reasons:
        reasons.append("No clear suspicious patterns detected, but model evaluation was applied.")

    return reasons
