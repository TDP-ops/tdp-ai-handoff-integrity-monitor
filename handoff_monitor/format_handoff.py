"""Opt-in file-format diagnostics attached to validated handoff evidence.

The same observed file paths are used for existing byte comparison and
format diagnostics. A failed format probe can only add ALERT; a successful
probe cannot upgrade an unproven receiver custody claim.
"""
from .validation import compare_handoff_validated
from .format_health import check_format_health
from .xlsx_formula_integrity import check_xlsx_formulas
from .xlsx_formula_headers import review_formula_headers
from .media_format_health import check_png_health, check_wav_health
from .pdf_fallback import observe_pdf_pages, compare_pdf_observations
from .docx_ordered_body import compare_docx_bodies


def compare_handoff_with_format_health(plan, sent, received, *,
                                      sender_files=None, receiver_files=None,
                                      formula_change_policies=None, **kwargs):
    result = compare_handoff_validated(
        plan, sent, received, sender_files=sender_files,
        receiver_files=receiver_files, **kwargs)
    result = dict(result, format_results={})
    if any(f.get("code") == "INVALID_MANIFEST"
           for f in result.get("findings", [])):
        result["format_status"] = "NOT_EVALUATED_INVALID_MANIFEST"
        return result
    # After validating caller arguments, normalize only absent evidence maps.
    # Preserve wrong-type inputs as INVALID_MANIFEST in the strict layer.
    sender_files = {} if sender_files is None else sender_files
    receiver_files = {} if receiver_files is None else receiver_files
    checks = []
    for role, manifest, file_map in (
            ("sender", sent, sender_files), ("receiver", received, receiver_files)):
        for artifact in manifest.get("artifacts", []):
            aid = artifact["artifact_id"]
            kind = artifact.get("kind")
            if kind not in ("csv", "json", "xlsx", "image", "audio", "db_schema", "text", "pdf"):
                continue
            path = file_map.get(aid) if isinstance(file_map, dict) else None
            if path is None:
                check = {"status": "UNKNOWN", "code": "FILE_NOT_OBSERVABLE"}
            else:
                if kind == "image":
                    check = check_png_health(path)
                elif kind == "audio":
                    check = check_wav_health(path)
                elif kind == "pdf":
                    check = observe_pdf_pages(path)
                else:
                    check = check_format_health(kind=kind, file_path=path)
            result["format_results"][role + ":" + aid] = check
            checks.append(check)
    if any(c["status"] == "ALERT" for c in checks):
        result["format_status"] = "ALERT"
        result["verdict"] = "ALERT"
    elif checks and all(c["status"] == "PASS_SCOPED" for c in checks):
        result["format_status"] = "PASS_SCOPED"
    else:
        result["format_status"] = "UNKNOWN"
    # Describe observed defect location without attributing causality to
    # transport. Identical damage at both ends is a pre-existing observation;
    # a receiver-only defect is new in B's observed bytes, not proof of where
    # it was introduced.
    result["media_defect_observations"] = {}
    for aid in sorted({
        a["artifact_id"] for event in (sent, received)
        for a in event.get("artifacts", [])
        if a.get("kind") in ("image", "audio")
    }):
        sender_check = result["format_results"].get("sender:" + aid)
        receiver_check = result["format_results"].get("receiver:" + aid)
        if not sender_check or not receiver_check:
            continue
        left, right = sender_check["status"], receiver_check["status"]
        if left == "ALERT" and right == "ALERT":
            scope = "DEFECT_OBSERVED_AT_BOTH_ENDPOINTS"
        elif left == "PASS_SCOPED" and right == "ALERT":
            scope = "DEFECT_OBSERVED_ONLY_AT_RECEIVER"
        elif left == "ALERT" and right == "PASS_SCOPED":
            scope = "DEFECT_OBSERVED_ONLY_AT_SENDER"
        else:
            scope = "DEFECT_ORIGIN_NOT_DETERMINABLE"
        result["media_defect_observations"][aid] = scope
    # PDF decoded page-stream checks are scoped diagnostics and cannot prove
    # rendered equivalence. Unsupported complexity is an explicit UNKNOWN.
    result["pdf_results"] = {}
    pdf_ids = sorted({
        a["artifact_id"] for event in (sent, received)
        for a in event.get("artifacts", []) if a.get("kind") == "pdf"
    })
    for aid in pdf_ids:
        left = sender_files.get(aid) if isinstance(sender_files, dict) else None
        right = receiver_files.get(aid) if isinstance(receiver_files, dict) else None
        if left is None or right is None:
            observation = {"status": "UNKNOWN", "code": "PDF_EVIDENCE_MISSING"}
        else:
            observation = compare_pdf_observations(left, right)
        result["pdf_results"][aid] = observation
        if observation["status"] == "ALERT":
            result["verdict"] = "ALERT"
    if any(o["status"] == "ALERT" for o in result["pdf_results"].values()):
        result["pdf_status"] = "ALERT"
    elif result["pdf_results"] and all(
            o["status"] == "PASS_SCOPED" for o in result["pdf_results"].values()):
        result["pdf_status"] = "PASS_SCOPED"
    elif result["pdf_results"]:
        result["pdf_status"] = "UNKNOWN"
    # Opt-in ordered DOCX body evidence: paragraphs and simple tables in
    # original sequence. Never replace the legacy paragraph extractor ID.
    result["docx_ordered_results"] = {}
    docx_ids = sorted({
        a["artifact_id"] for event in (sent, received)
        for a in event.get("artifacts", []) if a.get("kind") == "docx"
    })
    for aid in docx_ids:
        source = sender_files.get(aid) if isinstance(sender_files, dict) else None
        receiver = receiver_files.get(aid) if isinstance(receiver_files, dict) else None
        if source is None or receiver is None:
            observation = {"status": "UNKNOWN",
                           "code": "DOCX_ORDERED_BODY_EVIDENCE_MISSING"}
        else:
            sender_item = next((a for a in sent.get("artifacts", [])
                                if a["artifact_id"] == aid), None)
            receiver_item = next((a for a in received.get("artifacts", [])
                                  if a["artifact_id"] == aid), None)
            exact = bool(sender_item and receiver_item
                         and sender_item.get("checks", {}).get("exact_bytes") is True
                         and receiver_item.get("checks", {}).get("exact_bytes") is True)
            observation = compare_docx_bodies(
                source_file=source, receiver_file=receiver,
                require_exact_body=exact)
        result["docx_ordered_results"][aid] = observation
        if observation["status"] == "ALERT":
            result["verdict"] = "ALERT"
    if docx_ids:
        result["docx_ordered_status"] = (
            "ALERT" if any(x["status"] == "ALERT"
                           for x in result["docx_ordered_results"].values())
            else "UNKNOWN" if any(x["status"] == "UNKNOWN"
                                  for x in result["docx_ordered_results"].values())
            else "PASS_SCOPED")
    # Only verified observed XLSX bytes are compared; an explicit check can
    # report formula corruption without recalculating workbook expressions.
    xlsx_ids = sorted({
        a["artifact_id"]
        for event in (sent, received)
        for a in event.get("artifacts", [])
        if a.get("kind") == "xlsx"
    })
    result["formula_results"] = {}
    for aid in xlsx_ids:
        source = sender_files.get(aid) if isinstance(sender_files, dict) else None
        receiver = receiver_files.get(aid) if isinstance(receiver_files, dict) else None
        if source is None or receiver is None:
            observation = {"status": "UNKNOWN", "code": "FORMULA_BYTES_UNOBSERVABLE"}
        else:
            policy = (formula_change_policies.get(aid)
                      if isinstance(formula_change_policies, dict) else None)
            observation = check_xlsx_formulas(
                source_file=source, receiver_file=receiver,
                allowed_formula_changes=policy)
        result["formula_results"][aid] = observation
    if any(x["status"] == "ALERT" for x in result["formula_results"].values()):
        result["verdict"] = "ALERT"
        result["formula_status"] = "ALERT"
    elif result["formula_results"] and all(
            x["status"] == "PASS_SCOPED" for x in result["formula_results"].values()):
        result["formula_status"] = "PASS_SCOPED"
    elif result["formula_results"]:
        result["formula_status"] = "UNKNOWN"
    # A calculated first-row header is not a verified column label.
    # Inspect the cache as evidence only; formula preservation is handled
    # separately by formula_results and cannot upgrade this UNKNOWN.
    result["formula_header_results"] = {}
    for aid in xlsx_ids:
        requested = {
            check["sheet_name"] for manifest in (sent, received)
            for artifact in manifest.get("artifacts", [])
            if artifact.get("artifact_id") == aid
            for check in artifact.get("checks", {}).get("required_structure", [])
            if check.get("check_type") == "xlsx_required_columns"
        }
        if not requested:
            continue
        source = sender_files.get(aid) if isinstance(sender_files, dict) else None
        receiver = receiver_files.get(aid) if isinstance(receiver_files, dict) else None
        for sheet in sorted(requested):
            if source is None or receiver is None:
                observation = {"status": "UNKNOWN",
                               "code": "FORMULA_HEADER_OBSERVATION_UNAVAILABLE"}
            else:
                observation = review_formula_headers(
                    source_file=source, receiver_file=receiver,
                    sheet_name=sheet,
                    formula_result=result["formula_results"].get(aid))
            result["formula_header_results"][aid + ":" + sheet] = observation
            if observation["status"] == "ALERT":
                result["verdict"] = "ALERT"
    if result["formula_header_results"]:
        result["formula_header_status"] = (
            "ALERT" if any(x["status"] == "ALERT"
                           for x in result["formula_header_results"].values())
            else "UNKNOWN" if any(x["status"] == "UNKNOWN"
                                  for x in result["formula_header_results"].values())
            else "PASS_SCOPED")
    return result
