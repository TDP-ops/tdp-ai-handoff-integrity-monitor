"""Narrow, evidence-based file-format diagnostics; no format guessing.

Only mark ALERT when a required format has a demonstrably invalid
representation under its declared contract. Otherwise return UNKNOWN.
Do not use this to certify full document integrity or remote custody.
"""
import csv
import json
import zipfile
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
XLSX_REQUIRED = {"[Content_Types].xml", "xl/workbook.xml",
                 "xl/_rels/workbook.xml.rels"}
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def check_format_health(*, kind, file_path):
    """Recognize definite JSON/CSV/XLSX invalidity, not arbitrary parsers."""
    if kind not in ("json", "csv", "xlsx"):
        return {"status": "UNKNOWN", "code": "FORMAT_VALIDATOR_UNSUPPORTED"}
    try:
        p = Path(file_path)
        if p.is_symlink() or not p.is_file():
            return {"status": "UNKNOWN", "code": "FILE_NOT_OBSERVABLE"}
        if p.stat().st_size > MAX_BYTES:
            return {"status": "UNKNOWN", "code": "FILE_EXCEEDS_SUPPORTED_SIZE"}
        raw = p.read_bytes()
    except (TypeError, ValueError, OSError):
        return {"status": "UNKNOWN", "code": "FILE_NOT_OBSERVABLE"}
    if kind == "json":
        try:
            json.loads(raw.decode("utf-8-sig"),
                       parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        except (UnicodeError, json.JSONDecodeError, ValueError):
            return {"status": "ALERT", "code": "INVALID_JSON_DOCUMENT",
                    "stage": "file_format"}
        return {"status": "PASS_SCOPED", "code": "JSON_SYNTAX_VALID",
                "full_file_fidelity_proven": False}
    if kind == "csv":
        try:
            decoded = raw.decode("utf-8-sig")
            if "\x00" in decoded:
                return {"status": "ALERT", "code": "INVALID_CSV_UTF8",
                        "stage": "file_format"}
            rows = list(csv.reader(decoded.splitlines(keepends=True), strict=True))
            if not rows:
                return {"status": "ALERT", "code": "EMPTY_CSV_DOCUMENT",
                        "stage": "file_format"}
        except (UnicodeError, csv.Error):
            return {"status": "ALERT", "code": "INVALID_CSV_UTF8_OR_SYNTAX",
                    "stage": "file_format"}
        return {"status": "PASS_SCOPED", "code": "CSV_UTF8_SYNTAX_VALID",
                "full_file_fidelity_proven": False}
    if raw.startswith(OLE_MAGIC):
        return {"status": "UNKNOWN", "code": "ENCRYPTED_OR_UNSUPPORTED_XLSX"}
    try:
        with zipfile.ZipFile(p) as archive:
            names = set(archive.namelist())
            if not XLSX_REQUIRED.issubset(names):
                return {"status": "ALERT", "code": "INCOMPLETE_XLSX_PACKAGE",
                        "stage": "file_format"}
            if archive.testzip() is not None:
                return {"status": "ALERT", "code": "CORRUPT_XLSX_ARCHIVE",
                        "stage": "file_format"}
    except (zipfile.BadZipFile, EOFError, OSError, RuntimeError):
        return {"status": "ALERT", "code": "INVALID_XLSX_ARCHIVE",
                "stage": "file_format"}
    return {"status": "PASS_SCOPED", "code": "XLSX_PACKAGE_CHECKS_VALID",
            "full_file_fidelity_proven": False}
