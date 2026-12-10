"""
subject_search.py — Python port of SubjectSearch.normalize (issuer, EUD-255 AD-9).

The issuer stores issuance.subject_search, the subject as the search by name
compares it: NFD, without combining marks (\\p{M}), lower case (Locale.ROOT),
trimmed (String.trim: every char <= U+0020) and with runs of whitespace
(Java \\s: [ \\t\\n\\x0B\\f\\r]) collapsed to one space. Rows inserted by the ETL
bypass IssuanceMapper, so the column must be written here with the same
function; otherwise migrated credentials are not found by name.

Keep in sync with
src/main/java/es/in2/issuer/backend/shared/domain/util/SubjectSearch.java.
"""

import re
import unicodedata

_JAVA_WHITESPACE = re.compile(r"[ \t\n\x0b\f\r]+")


def _java_trim(value: str) -> str:
    start, end = 0, len(value)
    while start < end and value[start] <= " ":
        start += 1
    while end > start and value[end - 1] <= " ":
        end -= 1
    return value[start:end]


def normalize(value: str | None) -> str | None:
    """The normalized subject, or None for no subject."""
    if value is None:
        return None
    decomposed = unicodedata.normalize("NFD", value)
    without_marks = "".join(c for c in decomposed if not unicodedata.category(c).startswith("M"))
    return _JAVA_WHITESPACE.sub(" ", _java_trim(without_marks.lower()))
