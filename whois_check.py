import whois
import datetime
from .domain_utils import parse_whois_creation_date


def check_whois(domain: str):
    out = {"domain": domain, "error": None, "registrar": None, "creation_date": None, "age_days": None}
    try:
        w = whois.whois(domain)
        registrar = getattr(w, "registrar", None)
        creation_date = parse_whois_creation_date(w)

        if isinstance(creation_date, datetime.date) and not isinstance(creation_date, datetime.datetime):
            creation_date = datetime.datetime(creation_date.year, creation_date.month, creation_date.day)

        age_days = None
        if creation_date:
            now = datetime.datetime.utcnow()
            age_days = (now - creation_date).days

        out.update({
            "registrar": registrar,
            "creation_date": creation_date.isoformat() if isinstance(creation_date, datetime.datetime) else str(creation_date),
            "age_days": age_days
        })
    except Exception as e:
        # Instead of saving full raw text, only keep error message
        out["error"] = str(e).split("\n")[0]  # only first line
    return out
