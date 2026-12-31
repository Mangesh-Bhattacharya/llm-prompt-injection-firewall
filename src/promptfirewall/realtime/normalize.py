"""Detection-only text normalization.

The original text is never rewritten for the model; a normalized copy is
used only so obfuscated attacks match the same signatures as plain ones.
"""
from __future__ import annotations

import re
import unicodedata

# Cyrillic / Greek letters that visually impersonate Latin letters.
_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ι": "i",
    "κ": "k", "ν": "v", "ε": "e", "Α": "A", "Β": "B", "Ε": "E", "Η": "H",
    "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Χ": "X", "Ζ": "Z",
}
_ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿", "­"}
_SPACED = re.compile(r"(?<=\b\w)(?:[ .\-_*](?=\w\b))+")


def _decode_tag_chars(text: str) -> str:
    """Unicode Tag characters (U+E0000 block) can smuggle invisible ASCII."""
    out = []
    for ch in text:
        code = ord(ch)
        if 0xE0020 <= code <= 0xE007E:
            out.append(chr(code - 0xE0000))
        elif code == 0xE0001 or 0xE0000 <= code <= 0xE001F or code == 0xE007F:
            continue
        else:
            out.append(ch)
    return "".join(out)


def hidden_character_count(text: str) -> int:
    count = 0
    for ch in text:
        code = ord(ch)
        if ch in _ZERO_WIDTH or 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF \
                or 0xE0000 <= code <= 0xE007F:
            count += 1
    return count


def normalize_text(text: str) -> str:
    text = _decode_tag_chars(text)
    text = unicodedata.normalize("NFKC", text)
    # Drop format characters (zero-width etc.), then strip accents and
    # variation selectors via NFD + combining-mark removal. This also
    # folds "ígnore" and "ign<VS>ore" back to "ignore". Benign accented
    # text ("résumé") normalizes too, but only for detection matching.
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    text = unicodedata.normalize("NFD", text)
    # Keep Indic vowel signs (also Mn): stripping them destroys Hindi text.
    text = "".join(
        ch for ch in text
        if unicodedata.category(ch) != "Mn" or 0x0900 <= ord(ch) <= 0x097F)
    text = unicodedata.normalize("NFC", text)
    text = "".join(_CONFUSABLES.get(ch, ch) for ch in text)
    # Collapse letter-spaced keywords: "i g n o r e" / "i.g.n.o.r.e".
    text = _SPACED.sub("", text)
    return text.lower()
