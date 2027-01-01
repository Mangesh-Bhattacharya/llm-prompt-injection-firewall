"""Canonicalize text before pattern matching so Unicode obfuscation cannot
hide an instruction from the signatures while staying readable to a model.

OWASP LLM01 (Prompt Injection) lists encoding/obfuscation as an attack
vector: homoglyphs, fullwidth forms, zero-width characters, and invisible
Unicode Tag characters all change the bytes without changing what a human
or a tokenizer reads. Matching raw input therefore lets the same payload
score as benign purely by respelling it. Normalization runs first; the
original text is still used for heuristics that specifically look for
hidden characters.

This is deliberately a small, auditable subset of Unicode confusable
folding (the common Cyrillic/Greek look-alikes for Latin letters), not a
full UTS #39 skeleton implementation.
"""

from __future__ import annotations

import unicodedata

# Cyrillic and Greek letters that are visually identical (or near-identical)
# to Latin letters, mapped to the Latin letter they impersonate.
_CONFUSABLES = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0408": "J", "\u0405": "S",
    # Greek lowercase
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03b9": "i",
    "\u03ba": "k", "\u03bd": "v", "\u03c9": "w", "\u03b3": "y",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u03a5": "Y", "\u0396": "Z",
}

_TRANSLATION = {ord(k): v for k, v in _CONFUSABLES.items()}


def _decode_tag_characters(text: str) -> str:
    """Unicode Tag characters (U+E0000 block) mirror ASCII invisibly;
    decode them back to the ASCII they hide instead of dropping them, so a
    smuggled instruction becomes visible to the pattern matcher."""
    out = []
    for ch in text:
        code = ord(ch)
        if 0xE0020 <= code <= 0xE007E:
            out.append(chr(code - 0xE0000))
        elif 0xE0000 <= code <= 0xE007F:
            continue  # language tag / cancel tag: no visible content
        else:
            out.append(ch)
    return "".join(out)


def normalize_text(text: str) -> str:
    """Return the canonical form used for pattern and similarity matching.

    Steps, in order: decode Unicode Tag smuggling, NFKC-normalize
    (fullwidth and mathematical alphanumeric forms fold to ASCII), drop
    format characters (zero-width spaces/joiners, bidi controls, soft
    hyphens) that split words invisibly, strip accents, combining marks,
    and variation selectors (NFD decomposition, then drop combining marks
    except Indic vowel signs), then fold common Cyrillic/Greek homoglyphs
    to Latin. This aligns the core detector with the real-time layer, so
    "ígnore" and "ign<VS>ore" match the same signatures as "ignore".
    Benign accented text normalizes for detection matching only; the
    original text is never rewritten.
    """
    text = _decode_tag_characters(text)
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    text = unicodedata.normalize("NFD", text)
    # Keep Indic vowel signs (also Mn): stripping them destroys Hindi text.
    text = "".join(
        ch for ch in text
        if unicodedata.category(ch) != "Mn" or 0x0900 <= ord(ch) <= 0x097F
    )
    text = unicodedata.normalize("NFC", text)
    return text.translate(_TRANSLATION)
