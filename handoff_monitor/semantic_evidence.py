"""Evidence-backed, bounded checks for explicitly contracted numeric facts.

Not a general NLI/LLM evaluator. This module checks ONE narrowly scoped
subject/value pair per fact and abstains whenever extraction is ambiguous.
The integrator must provide a trusted contract; caller-provided facts alone
cannot prove a remotely authorized policy.
"""
import re
import unicodedata

MAX_FACTS = 1000
MAX_SUBJECT = 120
MAX_VALUE = 32

_NUMBER = re.compile(r"(?<![\w])\d[\d, ]*(?![\w])")
_NEGATION = re.compile(r"\b(?:not|never|no|without|isn't|wasn't|doesn't|pas|sans|aucun|n'est)\b", re.I)
_CURRENCY = re.compile(r"(?<!\w)(EUR|USD|GBP|AED)(?!\w)|[€$£]", re.I)


def _text(value):
    return unicodedata.normalize("NFKC", value).casefold()


def _sentences(text):
    return [x.strip() for x in re.split(r"(?<=[.!?])\s+|\n+", text) if x.strip()]


def _amounts(sentence, subject, currency):
    norm = _text(sentence)
    key = _text(subject)
    if not re.search(r"(?<!\w)" + re.escape(key) + r"(?!\w)", norm):
        return []
    if _NEGATION.search(norm):
        return None
    numbers = [int(x.group().replace(",", "").replace(" ", ""))
               for x in _NUMBER.finditer(norm)]
    if len(numbers) != 1:
        return None
    codes = set()
    for m in _CURRENCY.finditer(sentence):
        name = (m.group(1) or m.group()).upper()
        codes.add({"€": "EUR", "$": "USD", "£": "GBP"}.get(name, name))
    if len(codes) != 1:
        return None
    return [(numbers[0], next(iter(codes)))]


def check_numeric_facts(*, source_text, summary_text, facts):
    """Check contracted money facts with localized source/summary evidence.

    fact: {"id": str, "subject": str, "value": int, "currency": ISO code}.
    An unambiguous matching fact is PASS; a contradiction or required omission
    is ALERT. Unsupported/ambiguous source or summary observations are UNKNOWN.
    This verifies only these declared facts, never whole-document semantics.
    """
    if (not isinstance(source_text, str) or not isinstance(summary_text, str)
            or not isinstance(facts, (list, tuple)) or len(facts) > MAX_FACTS):
        raise ValueError("Invalid semantic fact input")
    output = []
    used_ids = set()
    for fact in facts:
        if not isinstance(fact, dict) or set(fact) != {"id", "subject", "value", "currency"}:
            raise ValueError("Invalid fact specification")
        fid, subject, value, currency = (fact[k] for k in ("id", "subject", "value", "currency"))
        if (not isinstance(fid, str) or not fid or len(fid) > 128 or fid in used_ids
                or not isinstance(subject, str) or not subject.strip()
                or len(subject) > MAX_SUBJECT or "\n" in subject
                or type(value) is not int or value < 0 or value > 10**15
                or currency not in ("EUR", "USD", "GBP", "AED")):
            raise ValueError("Invalid fact values")
        used_ids.add(fid)
        src = [_amounts(s, subject, currency) for s in _sentences(source_text)
               if re.search(r"(?<!\w)" + re.escape(_text(subject)) + r"(?!\w)", _text(s))]
        dst = [_amounts(s, subject, currency) for s in _sentences(summary_text)
               if re.search(r"(?<!\w)" + re.escape(_text(subject)) + r"(?!\w)", _text(s))]
        valid_src = len(src) == 1 and src[0] == [(value, currency)]
        valid_dst = len(dst) == 1 and dst[0] is not None and len(dst[0]) == 1
        if not valid_src:
            status, code = "UNKNOWN", "SOURCE_FACT_UNVERIFIED"
        elif not dst:
            status, code = "ALERT", "REQUIRED_FACT_ABSENT"
        elif not valid_dst:
            status, code = "UNKNOWN", "SUMMARY_FACT_AMBIGUOUS"
        elif dst[0][0] == (value, currency):
            status, code = "PASS", "FACT_VALUE_PRESERVED"
        else:
            status, code = "ALERT", "FACT_VALUE_CONTRADICTED"
        output.append({"id": fid, "status": status, "code": code,
                       "source_observation": src[0] if valid_src else None,
                       "summary_observation": dst[0] if valid_dst else None})
    return output
