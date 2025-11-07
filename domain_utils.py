import datetime

def get_domain(email: str) -> str:
    if "@" not in email:
        return ""
    return email.split("@")[-1].strip().lower()

def parse_whois_creation_date(w):
    cd = None
    try:
        cd = getattr(w, "creation_date", None)
        if isinstance(cd, list):
            cd = cd[0] if cd else None
        if isinstance(cd, str):
            for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%d-%b-%Y", "%Y.%m.%d"):
                try:
                    cd = datetime.datetime.strptime(cd, fmt)
                    break
                except Exception:
                    pass
    except Exception:
        cd = None
    return cd
