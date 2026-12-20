"""Report downloads: JSON and HTML (the PDF report is in report.py)."""
import html
import json
from dataclasses import asdict

def to_json(result):
    return json.dumps({"score": result["score"], "findings": [asdict(f) for f in result["findings"]]}, indent=2)

def to_html(result):
    return f"<meta charset='utf-8'><title>Code review</title><pre style='white-space:pre-wrap'>{html.escape(result['summary'])}</pre>"
