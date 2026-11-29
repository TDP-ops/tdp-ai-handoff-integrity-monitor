"""Bounded claim-to-source evidence retrieval and deterministic proof checks.

Candidate passages are not entailment. Only an exact normalized claim within
a source passage is locally confirmed here; paraphrases, negations and missing
evidence require a distinct independently evaluated semantic step. This module
does not contact a model/provider or authenticate document custody.
"""
import re
import unicodedata

MAX_TEXT = 2_000_000
MAX_CLAIMS = 1000
MAX_CLAIM_LENGTH = 4000
MAX_CANDIDATES = 10
WORD = re.compile(r"[\w]+", re.UNICODE)
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")


def _normalize(s):
    return " ".join(unicodedata.normalize("NFKC", s).casefold().split())


def _tokens(s):
    return set(WORD.findall(_normalize(s)))


def _sentences(text):
    result = []
    offset = 0
    for part in SENTENCE.split(text):
        if not part.strip():
            continue
        start = text.find(part, offset)
        if start == -1:
            continue
        end = start + len(part)
        offset = end
        result.append((start, end, part))
    return result


def retrieve_claim_evidence(*, source_text, claims, max_candidates=3):
    """Return source-grounded candidate spans and safe claim-level outcomes.

    claims: [{"id": "claim-1", "text": "...", "required": bool}, ...]
    Candidate matching uses lexical overlap only; it makes no semantic claims.
    A direct exact normalized match is a *scoped textual observation*.
    Absence of an arbitrary claim is UNKNOWN, including for required claims:
    summaries may paraphrase, and source coverage cannot be inferred from
    absence of literal words.
    """
    if not isinstance(source_text, str) or len(source_text) > MAX_TEXT:
        raise ValueError("Invalid source text")
    if (not isinstance(claims, (list, tuple)) or len(claims) > MAX_CLAIMS
            or type(max_candidates) is not int
            or not 1 <= max_candidates <= MAX_CANDIDATES):
        raise ValueError("Invalid claims or candidate limit")
    sentences = _sentences(source_text)
    results = []
    seen = set()
    for claim in claims:
        if (not isinstance(claim, dict)
                or set(claim) != {"id", "text", "required"}):
            raise ValueError("Claim needs id, text and required")
        cid, text, required = claim["id"], claim["text"], claim["required"]
        if (not isinstance(cid, str)
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", cid) is None
                or cid in seen or not isinstance(text, str) or not text.strip()
                or len(text) > MAX_CLAIM_LENGTH or type(required) is not bool):
            raise ValueError("Invalid claim identity or content")
        seen.add(cid)
        target = _normalize(text)
        ctokens = _tokens(text)
        ranked = []
        for start, end, passage in sentences:
            normalized = _normalize(passage)
            identical = target in normalized
            overlap = len(ctokens & _tokens(passage))
            if overlap == 0 and not identical:
                continue
            ranked.append((not identical, -overlap, start, end, passage, identical))
        ranked.sort(key=lambda x: x[:3])
        candidates = [
            {"start": start, "end": end, "text": passage,
             "exact_text_found": identical}
            for _, _, start, end, passage, identical
            in ranked[:max_candidates]
        ]
        exact = bool(candidates and candidates[0]["exact_text_found"])
        results.append({
            "id": cid, "claim": text, "required": required,
            "status": "PASS_EXACT_TEXT" if exact else "UNKNOWN",
            "code": "EXACT_CLAIM_IN_SOURCE" if exact
                    else "SEMANTIC_ENTAILMENT_NOT_ESTABLISHED",
            "evidence_candidates": candidates,
        })
    return results


def validate_claim_evidence(*, source_text, claim_results):
    """Reject fabricated/mislocated evidence spans in claim results.

    This establishes the provenance of *quoted local substrings*, not their
    semantic relevance or trustworthiness as externally received documents.
    """
    if not isinstance(source_text, str) or len(source_text) > MAX_TEXT:
        raise ValueError("Invalid source text")
    if not isinstance(claim_results, (list, tuple)) or len(claim_results) > MAX_CLAIMS:
        raise ValueError("Invalid claim results")
    for item in claim_results:
        if not isinstance(item, dict) or not isinstance(item.get("evidence_candidates"), list):
            return False
        for span in item["evidence_candidates"]:
            if not isinstance(span, dict):
                return False
            start, end, passage = (span.get(key) for key in ("start", "end", "text"))
            if (type(start) is not int or type(end) is not int
                    or not isinstance(passage, str) or not 0 <= start < end <= len(source_text)
                    or source_text[start:end] != passage):
                return False
    return True
