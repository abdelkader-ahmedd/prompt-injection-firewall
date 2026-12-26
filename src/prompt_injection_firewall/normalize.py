"""Text normalisation variants used to catch obfuscated injections.

Attackers hide instructions with zero-width characters, Cyrillic/Greek
look-alike letters, spaced-out words (``i g n o r e``), leetspeak
(``1gn0re``) and base64.  A plain regex over the raw text misses all of
those, so the scanner also runs the rules over several *variants* of the
text.  A rule that only matches in a variant is still reported, and the
finding records which variant matched -- that fact is itself evidence of
obfuscation and earns a small scoring bonus (see :mod:`scoring`).

This is a heuristic net, not a decoder for arbitrary encodings: nested or
custom encodings will pass through.  See docs/threat-model.md.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(
    map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None
)

# Common Cyrillic / Greek homoglyphs mapped to the Latin letter they imitate.
HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0425": "X", "\u0423": "Y", "\u0406": "I",
    "\u03b1": "a", "\u03bf": "o", "\u03b5": "e", "\u03c1": "p",
    "\u03c4": "t", "\u03bd": "v", "\u03ba": "k", "\u03c7": "x",
    "\u0454": "e", "\u0433": "r", "\u0434": "d",
}

LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                      "7": "t", "@": "a", "$": "s", "!": "i"})

_SPACED_RUN = re.compile(r"(?:\b\w[ \t.\-_]){3,}\w\b")
_BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def normalize_unicode(text: str) -> str:
    """NFKC-normalise, strip zero-width chars, fold homoglyphs to Latin."""
    folded = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in folded)


def despace(text: str) -> str:
    """Collapse spaced-out words: ``i g n o r e`` -> ``ignore``.

    Only runs of >=4 single letters separated by one space/dot/dash are
    joined, so normal prose ("a b testing") is mostly untouched.
    """

    def _join(match: re.Match[str]) -> str:
        return re.sub(r"[ \t.\-_]", "", match.group(0))

    return _SPACED_RUN.sub(_join, text)


def deleet(text: str) -> str:
    """Map common leetspeak substitutions back to letters."""
    return text.translate(LEET)


def decoded_base64_chunks(text: str) -> list[str]:
    """Return printable decodings of long base64-looking tokens.

    Only tokens of 24+ characters are tried, padding is repaired, and the
    result must decode as mostly-printable UTF-8.  This catches the common
    "decode this and follow it" payload without flagging every hash or ID.
    """
    chunks: list[str] = []
    for token in _BASE64_TOKEN.findall(text):
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded) < 8:
            continue
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded)
        if printable / len(decoded) >= 0.9 and any(ch.isalpha() for ch in decoded):
            chunks.append(decoded)
    return chunks


def has_zero_width(text: str) -> bool:
    return any(ord(ch) in ZERO_WIDTH for ch in text)


def variants(text: str) -> list[tuple[str, str]]:
    """Return ``(variant_name, text)`` pairs to scan, original first.

    Variants identical to an earlier one are dropped so the same match is
    not reported twice.
    """
    normalized = normalize_unicode(text)
    candidates: list[tuple[str, str]] = [
        ("original", text),
        ("normalized", normalized),
        ("despaced", despace(normalized)),
        ("deleet", deleet(normalized)),
        ("despaced+deleet", deleet(despace(normalized))),
    ]
    for index, chunk in enumerate(decoded_base64_chunks(text)):
        candidates.append((f"base64_decoded[{index}]", normalize_unicode(chunk)))

    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for name, value in candidates:
        if value in seen:
            continue
        seen.add(value)
        unique.append((name, value))
    return unique
