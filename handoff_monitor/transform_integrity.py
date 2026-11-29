"""Before/after integrity gate for explicitly modified UTF-8 text.

Do not confuse three distinct questions:
- Was B authorized to transform? (separate signed policy evidence)
- Were the sender/receiver versions actually observed? (local bytes + hashes)
- Were required statements/facts retained? (bounded deterministic checks)
This gate does not claim general semantic equivalence or remote receipt.
"""
import hashlib
from pathlib import Path

from .summary_integrity import review_summary
from .semantic_evidence import check_numeric_facts

MAX_BYTES = 2_000_000


def _read_text(path):
    if not isinstance(path, (str, Path)):
        raise ValueError("File path required")
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        raise ValueError("Unsafe or unavailable file")
    raw = p.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError("Text exceeds allowed size")
    return raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()


def check_text_transformation(*, source_file, result_file,
                              expected_source_sha256, expected_result_sha256,
                              authorized, required_text=None, numeric_facts=None):
    """Return a scoped decision with precise failure codes.

    authorized MUST be the separately verified policy result, NOT the
    agent's claim. A successful scoped review is not full semantic PASS.
    Expected hashes must be separately established by the caller. The
    output digest is never silently inferred from the output file itself.
    """
    if not isinstance(authorized, dict) or authorized.get("status") != "VERIFIED_POLICY_GRANT":
        if isinstance(authorized, dict) and authorized.get("status") == "ALERT":
            return {"status": "ALERT", "code": "TRANSFORMATION_NOT_AUTHORIZED",
                    "stage": "authorization"}
        return {"status": "UNKNOWN", "code": "TRANSFORMATION_AUTHORIZATION_UNVERIFIED",
                "stage": "authorization"}
    if (not isinstance(expected_source_sha256, str)
            or not isinstance(expected_result_sha256, str)
            or any(len(x) != 64 or any(c not in "0123456789abcdef" for c in x)
                   for x in (expected_source_sha256, expected_result_sha256))):
        return {"status": "UNKNOWN", "code": "TRANSFORMATION_EXPECTED_HASH_MISSING",
                "stage": "observation"}
    try:
        before, before_hash = _read_text(source_file)
        after, after_hash = _read_text(result_file)
    except (ValueError, OSError, UnicodeError):
        return {"status": "UNKNOWN", "code": "TRANSFORMATION_BYTES_UNAVAILABLE",
                "stage": "observation"}
    if before_hash != expected_source_sha256:
        return {"status": "ALERT", "code": "SOURCE_BYTES_MISMATCH",
                "stage": "observation"}
    if after_hash != expected_result_sha256:
        return {"status": "ALERT", "code": "RESULT_BYTES_MISMATCH",
                "stage": "observation"}
    try:
        review = review_summary(
            source_text=before, summary_text=after,
            contract_requirements=[] if required_text is None else required_text,
            numeric_facts=[] if numeric_facts is None else numeric_facts,
            sample_size=0)
    except (ValueError, TypeError):
        return {"status": "ALERT", "code": "INVALID_TRANSFORMATION_CONTRACT",
                "stage": "contract"}
    if review["status"] == "ALERT":
        problems = [x for x in review["numeric_facts"]
                    if x["status"] == "ALERT"]
        return {"status": "ALERT", "code": "REQUIRED_FACT_LOST_OR_CHANGED",
                "stage": "transformation", "violations": problems,
                "review": review}
    if any(x["status"] == "UNKNOWN" for x in review["numeric_facts"]):
        return {"status": "UNKNOWN", "code": "REQUIRED_FACT_AMBIGUOUS",
                "stage": "transformation", "review": review}
    if any(x["status"] == "UNKNOWN" for x in review["requirements"]):
        return {"status": "UNKNOWN", "code": "REQUIRED_TEXT_SEMANTIC_REVIEW",
                "stage": "transformation", "review": review}
    # With no explicit preservation obligations there is nothing to certify.
    if not review["requirements"] and not review["numeric_facts"]:
        return {"status": "UNKNOWN", "code": "PRESERVATION_CONTRACT_MISSING",
                "stage": "contract", "review": review}
    # Even a fully verified set of *contracted* facts cannot prove every
    # non-contracted semantic assertion remained correct.
    return {"status": "PASS_SCOPED", "code": "CONTRACTED_FACTS_PRESERVED",
            "stage": "transformation", "review": review,
            "full_semantic_fidelity_proven": False}
