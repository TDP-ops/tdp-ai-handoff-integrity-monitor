"""Dispatch only explicitly supported signed transformation contracts."""
from .transformation_findings import consolidate_findings
from .csv_transform_integrity import compare_csv_removals
from .json_transform_integrity import compare_json_removals
from .text_transform_integrity import compare_text_removals
from .sqlite_transform_integrity import compare_sqlite_removals
from .png_transform_integrity import compare_png_replacements
from .wav_transform_integrity import compare_wav_replacements
from .xlsx_transform_integrity import compare_xlsx_replacements
from .docx_transform_integrity import compare_docx_replacements
from .pdf_transform_integrity import compare_pdf_replacements

_COMPARATORS = {
    ("csv", "remove"): compare_csv_removals,
    ("json", "remove"): compare_json_removals,
    ("txt", "remove"): compare_text_removals,
    ("sqlite", "remove"): compare_sqlite_removals,
    ("png", "replace"): compare_png_replacements,
    ("wav", "replace"): compare_wav_replacements,
    ("xlsx", "replace"): compare_xlsx_replacements,
    ("docx", "replace"): compare_docx_replacements,
    ("pdf", "replace"): compare_pdf_replacements,
}


def compare_captured_transformation(evidence):
    """Internal entry point; evidence must come from the trusted registry.

    Unsupported signed parameters or limits must not silently pass.
    """
    if evidence.get("status") != "CAPTURED":
        return dict(evidence)
    instruction = evidence["instruction"]
    params = instruction["parameters"]
    operation = instruction["operation"]
    if not isinstance(params, dict) or not isinstance(params.get("format"), str):
        return {"status": "UNKNOWN", "code": "SIGNED_FORMAT_UNAVAILABLE"}
    comparator = _COMPARATORS.get((params["format"], operation))
    if comparator is None:
        return {"status": "UNKNOWN", "code": "SIGNED_OPERATION_UNSUPPORTED"}
    expected_keys = {"format", "transform_id"}
    if operation == "replace":
        expected_keys.add("replacements")
    if set(params) != expected_keys or instruction["limits"] != {}:
        return {"status": "UNKNOWN", "code": "SIGNED_PARAMETERS_OR_LIMITS_UNSUPPORTED"}
    # Protected selectors are disjoint by signature validation. Nested
    # selectors require additional ancestor/descendant checks before use.
    protection = None
    protected = instruction["protected"]
    if protected and params["format"] != "txt":
        if params["format"] not in ("csv", "json", "png", "wav", "xlsx", "sqlite", "docx", "pdf"):
            return {"status": "UNKNOWN", "code": "EXPLICIT_PROTECTION_NOT_YET_SUPPORTED"}
        from .protection_integrity import verify_protected_members
        protection = verify_protected_members(
            params["format"], evidence["before"]["data"],
            evidence["after"]["data"], protected)
    kwargs = dict(before=evidence["before"]["data"],
                  after=evidence["after"]["data"],
                  required=instruction["required"],
                  permitted=instruction["permitted"])
    if protected and params["format"] == "txt":
        kwargs["protected"] = protected
    if operation == "replace":
        if not isinstance(params["replacements"], dict):
            return {"status": "ALERT", "code": "INVALID_SIGNED_REPLACEMENTS"}
        kwargs["replacements"] = params["replacements"]
    result = comparator(**kwargs)
    findings = consolidate_findings(result, protection)
    if protection is not None and protection["status"] != "VERIFIED":
        # Retain the independent comparison even when protection fails.
        statuses = (result["status"], protection["status"])
        status = ("ALERT" if "ALERT" in statuses else
                  "ERROR" if "ERROR" in statuses else "UNKNOWN")
        primary = result if result["status"] == status else protection
        return {**result, **protection, "findings": findings,
                "transformation_comparison": result,
                "protection_comparison": protection,
                "status": status, "code": primary["code"]}
    return {**result, "findings": findings}
