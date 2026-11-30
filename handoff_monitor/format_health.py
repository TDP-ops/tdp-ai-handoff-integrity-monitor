"""Bounded evidence-based format diagnostics; never infer remote custody."""
import csv
import json
import sqlite3
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from .xlsx_structure import xlsx_sheet_names

MAX_BYTES = 8 * 1024 * 1024
XLSX_REQUIRED = {"[Content_Types].xml", "xl/workbook.xml",
                 "xl/_rels/workbook.xml.rels"}
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _alert(code):
    return {"status": "ALERT", "code": code, "stage": "file_format"}


def _scoped(code):
    return {"status": "PASS_SCOPED", "code": code,
            "full_file_fidelity_proven": False}


def _strict_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise KeyError("duplicate key")
        result[key] = value
    return result


def check_format_health(*, kind, file_path):
    """Only prove bounded violations of the explicitly declared format."""
    if kind not in ("json", "csv", "xlsx", "db_schema", "text"):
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
    if kind == "text":
        try:
            if b"\x00" in raw:
                return {"status": "UNKNOWN", "code": "TEXT_BINARY_OR_UNSUPPORTED_ENCODING"}
            raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return _alert("INVALID_TEXT_UTF8")
        return _scoped("TEXT_UTF8_SYNTAX_VALID")
    if kind == "db_schema":
        if not raw.startswith(b"SQLite format 3\x00"):
            return _alert("NOT_SQLITE_DATABASE")
        try:
            # Read-only snapshot: never create a database or change the file.
            connection = sqlite3.connect(
                p.resolve().as_uri() + "?mode=ro&immutable=1",
                uri=True, timeout=1)
            try:
                check = connection.execute("PRAGMA quick_check").fetchone()
            finally:
                connection.close()
            if check is None or check[0] != "ok":
                return _alert("SQLITE_INTEGRITY_CHECK_FAILED")
        except sqlite3.DatabaseError:
            return {"status": "UNKNOWN", "code": "SQLITE_INTEGRITY_UNVERIFIABLE"}
        return _scoped("SQLITE_QUICK_CHECK_VALID")
    if kind == "json":
        try:
            json.loads(raw.decode("utf-8-sig"),
                       object_pairs_hook=_strict_json_pairs,
                       parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
        except KeyError:
            # Duplicate members are ambiguous for required JSON pointers;
            # this is a strict TDP contract violation, not a claim that all
            # JSON implementations reject duplicate members.
            return _alert("DUPLICATE_JSON_KEYS")
        except (UnicodeError, json.JSONDecodeError, ValueError):
            return _alert("INVALID_JSON_DOCUMENT")
        return _scoped("JSON_SYNTAX_VALID")
    if kind == "csv":
        try:
            decoded = raw.decode("utf-8-sig")
            if "\x00" in decoded:
                return _alert("INVALID_CSV_UTF8")
            rows = list(csv.reader(decoded.splitlines(keepends=True), strict=True))
            if not rows:
                return _alert("EMPTY_CSV_DOCUMENT")
            if len(set(rows[0])) != len(rows[0]):
                return _alert("DUPLICATE_CSV_HEADER")
        except (UnicodeError, csv.Error):
            return _alert("INVALID_CSV_UTF8_OR_SYNTAX")
        return _scoped("CSV_UTF8_SYNTAX_VALID")
    if raw.startswith(OLE_MAGIC):
        return {"status": "UNKNOWN", "code": "ENCRYPTED_OR_UNSUPPORTED_XLSX"}
    try:
        with zipfile.ZipFile(p) as archive:
            names = set(archive.namelist())
            if not XLSX_REQUIRED.issubset(names):
                return _alert("INCOMPLETE_XLSX_PACKAGE")
            if archive.testzip() is not None:
                return _alert("CORRUPT_XLSX_ARCHIVE")
    except (zipfile.BadZipFile, EOFError, OSError, RuntimeError):
        return _alert("INVALID_XLSX_ARCHIVE")
    try:
        xlsx_sheet_names(p)
    except ValueError as error:
        if "Worksheet part missing" in str(error):
            return _alert("XLSX_WORKSHEET_PART_MISSING")
        return {"status": "UNKNOWN", "code": "XLSX_STRUCTURE_UNVERIFIABLE"}
    except (OSError, ET.ParseError, zipfile.BadZipFile, RuntimeError):
        return {"status": "UNKNOWN", "code": "XLSX_STRUCTURE_UNVERIFIABLE"}
    return _scoped("XLSX_PACKAGE_CHECKS_VALID")
