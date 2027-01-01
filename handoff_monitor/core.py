"""V0 deterministic handoff checks (partial implementation).

Manifest assertions are not independent evidence. Only caller-supplied file
paths are opened and hashed; independent receiver provenance is a later lot.
"""
from __future__ import annotations
import hashlib
from pathlib import Path


def observe_file(path):
    """Measure digest and byte count from the same stream of file contents.

    This is one read, not an atomic filesystem snapshot; concurrent mutation
    and path provenance remain outside the trust guarantees of lot 3.
    """
    h = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            h.update(chunk)
    return h.hexdigest(), size


def digest_file(path):
    """Return the SHA-256 computed over bytes actually read."""
    return observe_file(path)[0]


def finding(code, verdict, artifact_id=None, explanation=""):
    item = {"code": code, "verdict": verdict,
            "evidence_status": "observed" if verdict == "ALERT" else "unavailable",
            "explanation": explanation}
    if artifact_id is not None:
        item["artifact_id"] = artifact_id
    return item


def index_artifacts(items, issues, role):
    result = {}
    if not isinstance(items, list):
        issues.append(finding("INVALID_MANIFEST", "ALERT",
                              explanation=role + ": artifact inventory must be a list"))
        return result
    for a in items:
        if not isinstance(a, dict):
            issues.append(finding("INVALID_MANIFEST", "ALERT",
                                  explanation=role + ": artifact entry must be an object"))
            continue
        aid = a.get("artifact_id")
        if not isinstance(aid, str) or not aid:
            issues.append(finding("INVALID_MANIFEST", "ALERT",
                                  explanation=role + ": invalid artifact ID"))
            continue
        if aid in result:
            issues.append(finding("DUPLICATE_OR_UNEXPECTED", "ALERT", aid, role + ": duplicate ID"))
            continue
        if (not isinstance(a.get("artifact_version_id"), str)
                or not a["artifact_version_id"]
                or not isinstance(a.get("kind"), str)
                or not a["kind"]
                or type(a.get("required")) is not bool
                or not isinstance(a.get("observation"), dict)
                or not a["observation"].get("source")
                or not a["observation"].get("access")
                or not isinstance(a.get("checks", {}), dict)):
            issues.append(finding("INVALID_MANIFEST", "ALERT", aid,
                                  role + ": missing or malformed artifact identity/observation"))
            if not isinstance(a.get("checks", {}), dict):
                # Invalid checks cannot safely be evaluated downstream.
                continue
        result[aid] = a
    return result


def compare_handoff(plan, sent, received, *, sender_files=None, receiver_files=None, reference_files=None, history=None, policy_grants=None):
    """Return a deterministic verdict for one boundary and local file evidence.

    Does not authenticate caller-supplied evidence. Unsupported file extractors
    yield UNKNOWN; lineage and lifecycle checks are conservative and accept
    optional historical records / grants whose provenance is caller-owned.
    Schema validation remains a separate input prerequisite.
    """
    issues = []
    sender_files, receiver_files = sender_files or {}, receiver_files or {}
    reference_files = reference_files or {}
    if sent.get("manifest_role") != "sent" or received.get("manifest_role") != "received":
        issues.append(finding("INVALID_MANIFEST", "ALERT", explanation="Manifest roles are incorrect"))
    if (not isinstance(sent.get("event_id"), str) or not sent["event_id"]
            or not isinstance(received.get("event_id"), str) or not received["event_id"]):
        issues.append(finding("INVALID_MANIFEST", "ALERT",
                              explanation="Missing or invalid handoff event ID"))
    elif sent["event_id"] == received["event_id"]:
        issues.append(finding("DUPLICATE_OR_UNEXPECTED", "ALERT", explanation="Event ID reused"))
    for field in ("run_id", "handoff_id", "from_step", "to_step", "contract_id", "contract_version"):
        if not sent.get(field) or sent.get(field) != received.get(field):
            issues.append(finding("CONTRACT_MISMATCH", "ALERT", explanation=field + " mismatch"))
    if sent.get("run_id") != plan.get("run_id") or received.get("run_id") != plan.get("run_id"):
        issues.append(finding("CONTRACT_MISMATCH", "ALERT", explanation="Run plan differs"))
    matches = [c for c in plan.get("contracts", []) if
               c.get("contract_id") == sent.get("contract_id")
               and c.get("version") == sent.get("contract_version")
               and c.get("from_step") == sent.get("from_step")
               and c.get("to_step") == sent.get("to_step")]
    if len(matches) != 1:
        issues.append(finding("CONTRACT_MISMATCH", "ALERT", explanation="No unique contract"))
        return {"handoff_id": sent.get("handoff_id"), "verdict": "ALERT", "findings": issues}
    contract = matches[0]
    # A boundary must belong to the declared route, not merely to an
    # attacker-supplied contract with matching identifiers.
    # Full schema validation is an input prerequisite; older local test
    # fixtures without 'steps' retain their legacy semantics.
    if "steps" in plan:
        steps = plan["steps"]
        boundary = (sent.get("from_step"), sent.get("to_step"))
        if plan.get("journey_mode", "linear") == "dag":
            allowed_boundaries = {
                (c.get("from_step"), c.get("to_step"))
                for c in plan.get("contracts", [])
            }
        else:
            allowed_boundaries = set(zip(steps, steps[1:]))
        if (len(steps) != len(set(steps))
                or boundary not in allowed_boundaries):
            issues.append(finding("CONTRACT_MISMATCH", "ALERT",
                                  explanation="Boundary is not adjacent in the declared run plan"))
    required_rules = set(contract.get("required_rule_ids", []))
    if not set(plan.get("critical_rule_ids", [])).issubset(required_rules):
        issues.append(finding("MISSING_REQUIRED_RULE", "ALERT", explanation="Contract omits run-critical rules"))
    for role, manifest in (("sent", sent), ("received", received)):
        missing = required_rules - set(manifest.get("rule_ids", []))
        if missing:
            issues.append(finding("MISSING_REQUIRED_RULE", "ALERT", explanation=role + ": " + str(sorted(missing))))
    left = index_artifacts(sent.get("artifacts", []), issues, "sent")
    right = index_artifacts(received.get("artifacts", []), issues, "received")
    from .lineage import check_lineage, check_lifecycle, check_replacements
    accepted_old, accepted_new, replacement_issues = check_replacements(
        left, right, received, contract, policy_grants=policy_grants)
    issues.extend(replacement_issues)
    required = set(contract.get("required_artifact_ids", []))
    for aid in sorted(required):
        if aid not in left or (aid not in right and aid not in accepted_old):
            issues.append(finding("MISSING_REQUIRED_ARTIFACT", "ALERT", aid))
    for aid in sorted(set(left) ^ set(right)):
        if aid not in accepted_old and aid not in accepted_new and aid not in required:
            issues.append(finding("DUPLICATE_OR_UNEXPECTED", "ALERT", aid, "Inventory changed"))
    issues.extend(check_lineage(left, right, history=history))
    issues.extend(check_lifecycle(sent, received, contract, policy_grants=policy_grants))
    accepted = contract.get("accepted_versions", {})
    for aid in sorted(accepted_new):
        a = right[aid]
        if aid not in receiver_files:
            issues.append(finding("UNVERIFIABLE", "UNKNOWN", aid,
                                  "No actual replacement receiver bytes available"))
            continue
        try:
            received_digest = digest_file(receiver_files[aid])
        except (OSError, ValueError) as error:
            issues.append(finding("UNVERIFIABLE", "UNKNOWN", aid, type(error).__name__))
            continue
        if a.get("content_sha256") is not None and received_digest != a["content_sha256"]:
            issues.append(finding("DECLARED_HASH_MISMATCH", "ALERT", aid,
                                  "Replacement digest disagrees with locally observed bytes"))
        else:
            issues.append(finding("UNVERIFIABLE", "UNKNOWN", aid,
                                  "Replacement origin and authorization unverified"))
    for aid in sorted(set(left) & set(right)):
        a, b = left[aid], right[aid]
        av, bv = a.get("artifact_version_id"), b.get("artifact_version_id")
        if a.get("kind") != b.get("kind"):
            issues.append(finding("ARTIFACT_ID_COLLISION", "ALERT", aid, "Kind differs"))
        if a.get("required") != b.get("required") or (aid in required and a.get("required") is not True):
            issues.append(finding("MISSING_REQUIRED_RULE", "ALERT", aid,
                                  "Required artifact status weakened or inconsistent"))
        if av != bv:
            issues.append(finding("VERSION_ROLLBACK", "ALERT", aid, "Version differs"))
        # Native technical identifiers are not version authorizations. The
        # declared allowlist remains binding whenever it exists, and all
        # version equality, lineage and lifecycle checks remain unchanged.
        requires_allowlist = (contract.get("version_policy") != "observed_identity"
                              or aid in accepted)
        if requires_allowlist and (av not in accepted.get(aid, []) or bv not in accepted.get(aid, [])):
            issues.append(finding("STALE_ARTIFACT_VERSION", "ALERT", aid, "Version not accepted"))
        if (a.get("parent_version_ids", []) != b.get("parent_version_ids", [])
                or a.get("derived_from_artifact_ids", []) != b.get("derived_from_artifact_ids", [])
                or a.get("replaces_artifact_id") != b.get("replaces_artifact_id")):
            issues.append(finding("BROKEN_REFERENCE", "ALERT", aid, "Lineage differs"))
        ac, bc = a.get("checks", {}), b.get("checks", {})
        # Locally available files cannot override an observation explicitly
        # marked inaccessible or unchecked in a manifest. This still does not
        # authenticate an access="verified" claim (lot 5).
        for role, artifact in (("sender", a), ("receiver", b)):
            access = artifact.get("observation", {}).get("access")
            if access != "verified":
                item = finding("UNVERIFIABLE", "UNKNOWN", aid,
                               role.capitalize() + " access not verified in manifest")
                item["observation_role"] = role
                item["observation_access"] = access
                issues.append(item)
        if (a.get("observation", {}).get("source") == "receiver"
                or b.get("observation", {}).get("source") == "sender"):
            issues.append(finding("UNVERIFIABLE", "UNKNOWN", aid,
                                  "Observation source contradicts handoff role"))
        # The receiver cannot silently remove or weaken declared controls.
        # Equal declarations are still claims, not independently audited policy.
        if ac != bc:
            issues.append(finding("MISSING_REQUIRED_RULE", "ALERT", aid,
                                  "Artifact check declarations differ across handoff"))
        # Structure checks inspect supported local sender/receiver formats.
        # Unsupported typed extractors must abstain instead of claiming PASS.
        if ac.get("required_structure") or bc.get("required_structure"):
            from .structure import check_structure
            declared = ac.get("required_structure", [])
            issues.extend(check_structure(
                a.get("kind"), declared,
                sender_files.get(aid), receiver_files.get(aid), aid))
        if ac.get("quality_invariants") or bc.get("quality_invariants"):
            if a.get("kind") == "audio":
                from .structure import check_audio_quality
                issues.extend(check_audio_quality(
                    ac.get("quality_invariants", []),
                    sender_files.get(aid), receiver_files.get(aid), aid))
            elif a.get("kind") == "image":
                from .structure import check_image_quality
                issues.extend(check_image_quality(
                    ac.get("quality_invariants", []),
                    sender_files.get(aid), receiver_files.get(aid),
                    reference_files, aid))
            else:
                issues.append(finding("UNVERIFIABLE", "UNKNOWN", aid,
                                      "Quality metric not implemented"))
        unsupported = bool(ac.get("required_structure") or bc.get("required_structure")
                           or ac.get("quality_invariants") or bc.get("quality_invariants"))
        if ac.get("exact_bytes") is not True and bc.get("exact_bytes") is not True:
            if not unsupported:
                issues.append(finding("UNVERIFIABLE", "UNKNOWN", aid, "No supported checks configured"))
            continue
        if aid not in sender_files or aid not in receiver_files:
            if aid not in sender_files:
                issues.append(finding("SENDER_PATH_MISSING", "UNKNOWN", aid,
                                      "Sender observation path not supplied"))
            if aid not in receiver_files:
                issues.append(finding("RECEIVER_PATH_MISSING", "UNKNOWN", aid,
                                      "Receiver observation path not supplied"))
            continue
        observations = {}
        for role, paths in (("sender", sender_files), ("receiver", receiver_files)):
            try:
                observations[role] = observe_file(paths[aid])
            except (OSError, ValueError) as error:
                issues.append(finding(role.upper() + "_ACCESS_ERROR", "UNKNOWN", aid,
                                      type(error).__name__))
        if len(observations) != 2:
            continue
        sha_a, size_a = observations["sender"]
        sha_b, size_b = observations["receiver"]
        for declaration, observed_size, role in ((a, size_a, "sender"),
                                                  (b, size_b, "receiver")):
            if declaration.get("size_bytes") is not None and declaration["size_bytes"] != observed_size:
                issues.append(finding("DECLARED_SIZE_MISMATCH", "ALERT", aid,
                                      role + " declared size differs from opened file"))
        if a.get("size_bytes") is not None and b.get("size_bytes") is not None and a["size_bytes"] != b["size_bytes"]:
            issues.append(finding("DECLARED_SIZE_MISMATCH", "ALERT", aid,
                                  "Declared sizes disagree across exact-byte handoff"))
        if a.get("content_sha256") is not None and a["content_sha256"] != sha_a:
            issues.append(finding("DECLARED_HASH_MISMATCH", "ALERT", aid, "Sent digest does not match bytes"))
        if b.get("content_sha256") is not None and b["content_sha256"] != sha_b:
            issues.append(finding("DECLARED_HASH_MISMATCH", "ALERT", aid, "Received digest does not match bytes"))
        if sha_a != sha_b:
            issues.append(finding("HASH_MISMATCH", "ALERT", aid, "Actual file bytes differ"))
        elif not any(
                f.get("artifact_id") == aid and f["verdict"] in ("ALERT", "UNKNOWN")
                for f in issues):
            issues.append({"code": "EXACT_BYTES_MATCH", "verdict": "PASS", "artifact_id": aid,
                           "evidence_status": "observed", "explanation": "Locally computed byte hashes match"})
    if not left and not right:
        issues.append(finding("UNVERIFIABLE", "UNKNOWN", explanation="Empty inventory"))
    verdict = ("ALERT" if any(i["verdict"] == "ALERT" for i in issues) else
               "UNKNOWN" if any(i["verdict"] == "UNKNOWN" for i in issues) else "PASS")
    if verdict == "PASS" and not any(i["code"] == "EXACT_BYTES_MATCH" for i in issues):
        issues.append(finding("UNVERIFIABLE", "UNKNOWN", explanation="No measured evidence"))
        verdict = "UNKNOWN"
    return {"handoff_id": sent.get("handoff_id"), "verdict": verdict, "findings": issues}


def _check_authenticated_tabular_structure(path, artifact, body):
    """Check a private snapshot matching the authenticated arrival."""
    import tempfile
    from .structure import check_structure, check_audio_quality

    kind = artifact.get("kind")
    checks = artifact.get("checks", {})
    if kind not in ("csv", "json", "audio", "image", "xlsx", "docx", "pdf", "db_schema", "text") or checks.get("exact_bytes") is not True:
        return None
    declared = checks.get("required_structure", [])
    quality = checks.get("quality_invariants", []) if kind == "audio" else []
    size = body["size_bytes"]
    if type(size) is not int or not 0 <= size <= 32 * 1024 * 1024:
        return None
    try:
        with Path(path).open("rb") as stream:
            data = stream.read(size + 1)
        if len(data) != size or hashlib.sha256(data).hexdigest() != body["content_sha256"]:
            return None
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / ("verified." + {"audio": "wav", "image": "png", "db_schema": "sqlite", "text": "txt"}.get(kind, kind))
            snapshot.write_bytes(data)
            issues = check_structure(kind, declared, snapshot, snapshot,
                                     artifact["artifact_id"])
            if kind == "audio":
                issues.extend(check_audio_quality(
                    quality, snapshot, snapshot, artifact["artifact_id"]))
            from .format_health import check_format_health
            from .media_format_health import check_png_health, check_wav_health
            from .pdf_fallback import observe_pdf_pages
            health = (check_wav_health(snapshot) if kind == "audio" else
                      check_png_health(snapshot) if kind == "image" else
                      None if kind == "docx" else
                      observe_pdf_pages(snapshot) if kind == "pdf" else
                      check_format_health(kind=kind, file_path=snapshot))
            formula = None
            headers = {}
            if kind == "xlsx":
                from .xlsx_formula_integrity import check_xlsx_formulas
                from .xlsx_formula_headers import review_formula_headers
                formula = check_xlsx_formulas(
                    source_file=snapshot, receiver_file=snapshot,
                    allowed_formula_changes=None)
                for check in declared:
                    if check.get("check_type") == "xlsx_required_columns":
                        sheet = check["sheet_name"]
                        headers[sheet] = review_formula_headers(
                            source_file=snapshot, receiver_file=snapshot,
                            sheet_name=sheet, formula_result=formula)
            ordered = None
            if kind == "docx":
                from .docx_ordered_body import compare_docx_bodies
                ordered = compare_docx_bodies(
                    source_file=snapshot, receiver_file=snapshot,
                    require_exact_body=True)
            pdf = None
            if kind == "pdf":
                from .pdf_fallback import compare_pdf_observations
                pdf = compare_pdf_observations(snapshot, snapshot)
            return issues, health, formula, headers, ordered, pdf
    except (OSError, ValueError):
        return None


def merge_transfer_result(local, transfer, *, received=None, sender_files=None):
    """Add scoped authenticated observations without weakening local findings."""
    merged = dict(local, transfer_result=transfer)
    merged["findings"] = list(local.get("findings", []))
    for key in ("format_results", "formula_results", "formula_header_results",
                "docx_ordered_results", "pdf_results"):
        if key in local:
            merged[key] = dict(local[key])
    status = transfer["status"]
    if status != "VERIFIED":
        verdict = "ALERT" if status == "ALERT" else "UNKNOWN"
        direct = any(isinstance(check, dict) and check.get("authentication_status") == "VERIFIED_DIRECT_OBSERVATION"
                     for outcome in transfer.get("artifacts", {}).values()
                     for check in outcome.get("checks", {}).values())
        merged["findings"].append(finding(transfer["code"], verdict,
                                         explanation=("Authenticated transfer evidence" if direct
                                                      else "Signed transfer evidence")))
        if verdict == "ALERT" or local["verdict"] != "ALERT":
            merged["verdict"] = verdict
    for artifact_id, outcome in transfer.get("artifacts", {}).items():
        instructions = outcome.get("instruction_integrity")
        if instructions is not None:
            instruction_status = instructions["status"]
            merged.setdefault("instruction_results", {})[artifact_id] = instructions
            verdict = {"VERIFIED": "PASS", "ALERT": "ALERT", "UNKNOWN": "UNKNOWN"}[
                instruction_status]
            issue = finding(instructions["reason"].upper(), verdict, artifact_id,
                            explanation="Authenticated transfer instruction content")
            merged["findings"].append(issue)
            if verdict == "ALERT" or (verdict == "UNKNOWN"
                                       and merged["verdict"] not in ("ALERT", "ERROR")):
                merged["verdict"] = verdict
        if outcome.get("scope") != "collected_dispatch_and_arrival":
            continue
        status = outcome["status"]
        verdict = {"VERIFIED": "PASS", "ALERT": "ALERT", "UNKNOWN": "UNKNOWN"}[status]
        direct = any(isinstance(check, dict) and check.get("authentication_status") == "VERIFIED_DIRECT_OBSERVATION"
                     for check in outcome.get("checks", {}).values())
        item = finding(outcome["code"], verdict, artifact_id,
                       explanation=("Collected authenticated transfer evidence" if direct
                                    else "Collected signed transfer evidence"))
        if status == "VERIFIED":
            item["evidence_status"] = "observed"
        item["transfer_scope"] = outcome["scope"]
        item["stage_reasons"] = dict(outcome.get("stage_reasons", {}))
        item["unconfirmed_stages"] = list(outcome.get("unconfirmed_stages", []))
        merged["findings"].append(item)
    if received is not None:
        inventory = {a["artifact_id"]: a for a in received.get("artifacts", [])}
        resolved = set()
        resolved_unchecked = set()
        for aid, outcome in transfer.get("artifacts", {}).items():
            if (outcome.get("scope") != "collected_dispatch_and_arrival"
                    or outcome.get("status") != "VERIFIED"):
                continue
            body = outcome["checks"]["arrival"]["arrival"]["body"]
            artifact = inventory.get(aid)
            if artifact is None:
                continue
            mismatch = False
            for field, code in (("content_sha256", "DECLARED_HASH_MISMATCH"),
                                ("size_bytes", "DECLARED_SIZE_MISMATCH")):
                if artifact.get(field) is not None and artifact[field] != body[field]:
                    merged["findings"].append(finding(
                        code, "ALERT", aid,
                        "Receiver declaration differs from authenticated arrival"))
                    mismatch = True
            if mismatch:
                merged["verdict"] = "ALERT"
                continue
            if not all(artifact.get(field) == body[field]
                       for field in ("content_sha256", "size_bytes")):
                continue
            missing_path = any(f.get("artifact_id") == aid
                               and f.get("code") == "RECEIVER_PATH_MISSING"
                               for f in merged["findings"])
            unchecked = any(f.get("artifact_id") == aid
                            and f.get("code") == "UNVERIFIABLE"
                            and f.get("observation_role") == "receiver"
                            and f.get("observation_access") == "not_checked"
                            for f in merged["findings"])
            if not (missing_path or unchecked):
                continue
            # The missing-path branch also skipped the local sender read.
            if aid not in (sender_files or {}):
                continue
            try:
                sha, size = observe_file(sender_files[aid])
            except (OSError, ValueError) as error:
                merged["findings"].append(finding(
                    "SENDER_ACCESS_ERROR", "UNKNOWN", aid, type(error).__name__))
                continue
            if (sha, size) != (body["content_sha256"], body["size_bytes"]):
                merged["findings"].append(finding(
                    "HASH_MISMATCH", "ALERT", aid,
                    "Local sender bytes differ from authenticated arrival"))
                merged["verdict"] = "ALERT"
                continue
            missing_structure = [
                f for f in merged["findings"]
                if f.get("artifact_id") == aid
                and f.get("verdict") == "UNKNOWN"
                and f.get("observation_role") == "receiver"
                and f.get("structure_evidence_missing") is True
                and f.get("structure_kind") == artifact.get("kind")]
            format_key = "receiver:" + aid
            format_missing = (merged.get("format_results", {}).get(format_key, {})
                              .get("code") == "FILE_NOT_OBSERVABLE")
            formula_missing = (merged.get("formula_results", {}).get(aid, {})
                               .get("code") == "FORMULA_BYTES_UNOBSERVABLE")
            header_missing = any(
                key.startswith(aid + ":")
                and value.get("code") == "FORMULA_HEADER_OBSERVATION_UNAVAILABLE"
                for key, value in merged.get("formula_header_results", {}).items())
            ordered_missing = (merged.get("docx_ordered_results", {}).get(aid, {})
                               .get("code") == "DOCX_ORDERED_BODY_EVIDENCE_MISSING")
            pdf_missing = (merged.get("pdf_results", {}).get(aid, {})
                           .get("code") == "PDF_EVIDENCE_MISSING")
            if (missing_structure or format_missing or formula_missing
                    or header_missing or ordered_missing or pdf_missing):
                evaluated = _check_authenticated_tabular_structure(
                    sender_files[aid], artifact, body)
                if evaluated is not None:
                    checked, health, formula, headers, ordered, pdf = evaluated
                    if pdf_missing and pdf is not None:
                        merged["pdf_results"][aid] = dict(
                            pdf, evidence_scope="authenticated_matching_bytes")
                    if ordered_missing and ordered is not None:
                        merged["docx_ordered_results"][aid] = dict(
                            ordered, evidence_scope="authenticated_matching_bytes")
                    if formula_missing and formula is not None:
                        merged["formula_results"][aid] = dict(
                            formula, evidence_scope="authenticated_matching_bytes")
                    for sheet, header in headers.items():
                        key = aid + ":" + sheet
                        if (merged.get("formula_header_results", {}).get(key, {})
                                .get("code") == "FORMULA_HEADER_OBSERVATION_UNAVAILABLE"):
                            merged["formula_header_results"][key] = dict(
                                header, evidence_scope="authenticated_matching_bytes")
                    if format_missing and health is not None:
                        merged["format_results"][format_key] = dict(
                            health, evidence_scope="authenticated_matching_bytes")
                        statuses = [v["status"] for v in merged["format_results"].values()]
                        merged["format_status"] = (
                            "ALERT" if "ALERT" in statuses else
                            "PASS_SCOPED" if all(s == "PASS_SCOPED" for s in statuses)
                            else "UNKNOWN")
                        if merged["format_status"] == "ALERT":
                            merged["verdict"] = "ALERT"
                    if not checked and missing_structure:
                        merged["findings"] = [
                            f for f in merged["findings"]
                            if f not in missing_structure]
                        item = finding(
                            "STRUCTURE_CONFIRMED_BY_SIGNED_ARRIVAL", "PASS", aid,
                            "Required structure checked on matching authenticated bytes")
                        item["evidence_status"] = "observed"
                        merged["findings"].append(item)
                    elif any(f.get("verdict") == "ALERT" for f in checked):
                        merged["findings"].extend(
                            f for f in checked if f.get("verdict") == "ALERT")
                        merged["verdict"] = "ALERT"
            if missing_path:
                resolved.add(aid)
            if unchecked:
                resolved_unchecked.add(aid)
        for results_key, status_key in (
                ("formula_results", "formula_status"),
                ("formula_header_results", "formula_header_status"),
                ("docx_ordered_results", "docx_ordered_status"),
                ("pdf_results", "pdf_status")):
            results = merged.get(results_key, {})
            if not results:
                continue
            statuses = [item["status"] for item in results.values()]
            merged[status_key] = (
                "ALERT" if "ALERT" in statuses else
                "PASS_SCOPED" if all(s == "PASS_SCOPED" for s in statuses)
                else "UNKNOWN")
            if merged[status_key] == "ALERT":
                merged["verdict"] = "ALERT"
        if resolved_unchecked:
            merged["receiver_checks_confirmed"] = sorted(resolved_unchecked)
        if resolved or resolved_unchecked:
            merged["findings"] = [
                f for f in merged["findings"]
                if not (f.get("code") == "RECEIVER_PATH_MISSING"
                        and f.get("artifact_id") in resolved)
                and not (f.get("code") == "UNVERIFIABLE"
                         and f.get("observation_role") == "receiver"
                         and f.get("observation_access") == "not_checked"
                         and f.get("artifact_id") in resolved_unchecked)]
            for aid in sorted(resolved):
                item = finding("RECEIVER_PATH_RESOLVED_BY_SIGNED_ARRIVAL", "PASS",
                               aid, "Local sender bytes match authenticated arrival")
                item["evidence_status"] = "observed"
                merged["findings"].append(item)
            for aid in sorted(resolved_unchecked):
                item = finding("RECEIVER_CHECK_CONFIRMED_BY_SIGNED_ARRIVAL", "PASS",
                               aid, "Authenticated arrival supplies receiver observation")
                item["evidence_status"] = "observed"
                merged["findings"].append(item)
            if (merged["verdict"] == "UNKNOWN" and transfer["status"] == "VERIFIED"
                    and not any(f.get("verdict") in ("UNKNOWN", "ALERT")
                                for f in merged["findings"])
                    and not any(merged.get(status_key) == "UNKNOWN"
                                and (results_key != "format_results"
                                     or merged.get(results_key))
                                for results_key, status_key in (
                                    ("format_results", "format_status"),
                                    ("pdf_results", "pdf_status"),
                                    ("docx_ordered_results", "docx_ordered_status"),
                                    ("formula_results", "formula_status"),
                                    ("formula_header_results", "formula_header_status")))):
                merged["verdict"] = "PASS"
    return merged

