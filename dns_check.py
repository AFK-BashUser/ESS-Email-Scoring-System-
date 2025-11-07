import dns.resolver

def check_dns_records(domain: str):
    results = {"MX": [], "SPF": None, "DMARC": None, "error": None}
    try:
        # MX
        try:
            answers = dns.resolver.resolve(domain, "MX")
            mx_hosts = []
            for r in answers:
                try:
                    mx_hosts.append(str(r.exchange).rstrip("."))
                except Exception:
                    mx_hosts.append(str(r))
            results["MX"] = mx_hosts
        except Exception:
            results["MX"] = []

        # TXT for SPF
        try:
            answers = dns.resolver.resolve(domain, "TXT")
            for r in answers:
                txt = r.to_text().strip('"')
                if txt.lower().startswith("v=spf1"):
                    results["SPF"] = txt
        except Exception:
            pass

        # DMARC
        try:
            dmarc_name = "_dmarc." + domain
            answers = dns.resolver.resolve(dmarc_name, "TXT")
            for r in answers:
                txt = r.to_text().strip('"')
                if "v=DMARC1" in txt or "v=dmarc1" in txt.lower():
                    results["DMARC"] = txt
        except Exception:
            results["DMARC"] = None

    except Exception as e:
        results["error"] = str(e)

    return results
