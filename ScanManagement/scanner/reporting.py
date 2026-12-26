"""Render completed assessment snapshots without network access or credentials."""

import csv
import io
from pathlib import Path
import unicodedata

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from .models import ScanResult, ScanStatus


FINAL_STATUSES = {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED}
CSV_FIELDS = (
    "scan_id", "scan_status", "total_checks", "check_id", "title", "resource",
    "auth_context", "status", "evidence", "explanation", "remediation", "severity", "rationale",
)
REPORT_CSP = (
    "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
    "form-action 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"
)

_templates = Environment(
    loader=FileSystemLoader(Path(__file__).resolve().parent.parent / "templates"),
    autoescape=select_autoescape(("html", "xml"), default_for_string=True, default=True),
    undefined=StrictUndefined,
)


def _report_data(snapshot: ScanResult) -> dict:
    if snapshot.status not in FINAL_STATUSES:
        raise ValueError("Reports require a final scan status.")
    data = snapshot.to_dict()
    data.setdefault("total_checks", len(snapshot.results))
    return data


def csv_safe_cell(value: object) -> str:
    """Neutralize spreadsheet formulas, including whitespace-obscured prefixes.

    Preserve original text except for a leading apostrophe on risky cells.
    CSV quoting alone does not stop spreadsheet formula interpretation.
    """
    text = "" if value is None else str(value)
    prefix = unicodedata.normalize("NFKC", text)
    i = 0
    control_prefix = False
    while i < len(prefix) and (prefix[i].isspace() or unicodedata.category(prefix[i]) in {"Cc", "Cf"}):
        if unicodedata.category(prefix[i]) in {"Cc", "Cf"}:
            control_prefix = True
        i += 1
    if control_prefix or (i < len(prefix) and prefix[i] in "=+-@"):
        return "'" + text
    return text


def generate_csv_report(snapshot: ScanResult) -> str:
    data = _report_data(snapshot)
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writeheader()
    for finding in data["results"]:
        row = {"scan_id": data["scan_id"], "scan_status": data["status"],
               "total_checks": data["total_checks"], **finding}
        writer.writerow({key: csv_safe_cell(row.get(key, "")) for key in CSV_FIELDS})
    return buffer.getvalue()


def generate_html_report(snapshot: ScanResult) -> str:
    data = _report_data(snapshot)
    counts = {status: sum(f["status"] == status for f in data["results"])
              for status in ("pass", "fail", "inconclusive", "error", "not_applicable")}
    return _templates.get_template("report.html").render(scan=data, counts=counts, report_csp=REPORT_CSP)
