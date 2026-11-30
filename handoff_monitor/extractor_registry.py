"""Closed, immutable registry of pinned deterministic structural extractors.

An extractor ID identifies a precise representation and hashing algorithm, not
merely a parser family. No aliases, silent upgrades, dynamic imports or
caller-supplied registrations are allowed in this version.
"""
from types import MappingProxyType

from .docx_structure import DOCX_EXTRACTOR_ID
from .pdf_structure import PDF_PAGE_EXTRACTOR_ID
from .text_structure import TEXT_EXTRACTOR_ID

# Registry keys are the exact versioned identifiers recorded in manifests.
# Each entry binds an ID to the *specific* check and artifact kind.
EXTRACTORS = MappingProxyType({
    TEXT_EXTRACTOR_ID: ("text", "text_required_segment_sha256"),
    DOCX_EXTRACTOR_ID: ("docx", "docx_required_paragraph_sha256"),
    PDF_PAGE_EXTRACTOR_ID: ("pdf", "pdf_required_page_sha256"),
})


def check_extractor(*, kind, check_type, extractor_id):
    """Identify supported algorithms; do not execute unverified alternatives.

    Returns a distinct reason for an unregistered ID versus a known ID
    used for the wrong format/check. Both are UNKNOWN, not invalid bytes.
    """
    spec = EXTRACTORS.get(extractor_id) if isinstance(extractor_id, str) else None
    if spec is None:
        return {"status": "UNKNOWN", "code": "EXTRACTOR_NOT_REGISTERED",
                "extractor_id": extractor_id}
    if spec != (kind, check_type):
        return {"status": "UNKNOWN", "code": "EXTRACTOR_INCOMPATIBLE",
                "extractor_id": extractor_id}
    return {"status": "APPROVED", "code": "EXTRACTOR_APPROVED",
            "extractor_id": extractor_id}
