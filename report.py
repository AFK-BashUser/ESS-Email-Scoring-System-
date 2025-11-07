import json

def save_report_as_json(result, filename):
    with open(filename, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
