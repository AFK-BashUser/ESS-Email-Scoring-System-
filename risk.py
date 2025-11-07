def calculate_risk(whois_data, dns_data):
    score = 0
    reasons = []

    if whois_data.get("error"):
        score += 10
        reasons.append("WHOIS lookup failed or domain possibly invalid")

    age = whois_data.get("age_days")
    if age is not None:
        try:
            age = int(age)
            if age < 10:
                score += 50
                reasons.append("Domain extremely new (<10 days)")
            elif age < 30:
                score += 30
                reasons.append("Domain recently created (<30 days)")
            elif age < 365:
                score += 10
                reasons.append("Domain age < 1 year")
        except Exception:
            pass
    else:
        score += 5
        reasons.append("Creation date not available")

    if not dns_data.get("MX"):
        score += 30
        reasons.append("No MX record found")

    if not dns_data.get("SPF"):
        score += 20
        reasons.append("SPF not configured")

    if not dns_data.get("DMARC"):
        score += 10
        reasons.append("DMARC not configured")

    if score > 100:
        score = 100

    if score >= 70:
        level = "High"
    elif score >= 35:
        level = "Medium"
    else:
        level = "Low"

    return {"score": score, "level": level, "reasons": reasons}
