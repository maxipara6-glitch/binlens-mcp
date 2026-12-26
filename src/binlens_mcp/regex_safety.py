"""Static safety checks for user-supplied regular expressions.

Python's ``re`` engine is a backtracking matcher with no timeout.  Rather than
running attacker-controlled patterns to completion, binlens rejects patterns
that are known to cause catastrophic (or ambiguous nested) backtracking:

* backreferences (``\\1``, ``(?P=name)``);
* a repeated group whose body already contains a quantifier or alternation
  (``(a+)+``, ``(a*)*``, ``(a|aa)+``);
* oversized patterns, repetition counts, or compiler inputs that overflow the
  standard library parser.

Compilation is also wrapped so ``RecursionError``/``OverflowError``/``ValueError``
from ``re`` become a structured ``RegexSafetyError`` that callers convert to
``InvalidArgument``.
"""

from __future__ import annotations

import re
from typing import Any

MAX_REGEX_PATTERN_LENGTH = 2048
MAX_REGEX_REPEAT = 1024
MAX_REGEX_REPEAT_DIGITS = 6
HEAVY_REPEAT_THRESHOLD = 512

# Probe characters for class-vs-class overlaps: all of ASCII plus a few
# non-ASCII characters covering letters, spaces, symbols, marks and controls.
_CLASS_OVERLAP_PROBES: tuple[str, ...] = tuple(chr(code) for code in range(0x80)) + (
    "\u00e9",  # letter
    "\u4e2d",  # CJK letter
    "\u00a0",  # no-break space
    "\u3000",  # ideographic space
    "\u20ac",  # euro sign
    "\U0001f600",  # emoji
    "\u0301",  # combining acute accent
    "\u0085",  # next line
)

_SIMPLE_CHAR_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "f": "\f",
    "v": "\v",
    "a": "\a",
    "0": "\x00",
}
_HEX_ESCAPE_WIDTH = {"x": 2, "u": 4, "U": 8}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

# Python's re also reads {,n} and {,} as quantifiers (0 to n, 0 to unbounded),
# so the minimum count is optional once a comma is present.
_QUANTIFIER_RE = re.compile(r"\{(\d*)(?:,(\d*))?\}")


class RegexSafetyError(ValueError):
    """The pattern is invalid or rejected as unsafe to execute."""


def _fail(reason: str) -> None:
    raise RegexSafetyError(reason)


# Shorthand pairs that can never match the same character. Every other pair of
# \w \d \s \W \D \S overlaps somewhere in Unicode.
_CAT_DISJOINT_PAIRS = frozenset(
    {
        frozenset(("w", "s")),
        frozenset(("w", "W")),
        frozenset(("d", "s")),
        frozenset(("d", "W")),
        frozenset(("d", "D")),
        frozenset(("s", "S")),
    }
)


def _cat_overlap(a: str, b: str) -> bool:
    """True when shorthand classes ``\\<a>`` and ``\\<b>`` can match a common character."""

    return frozenset((a, b)) not in _CAT_DISJOINT_PAIRS


def _cat_matches_char(cat: str, ch: str) -> bool:
    if cat == "w":
        return ch.isalnum() or ch == "_"
    if cat == "W":
        return not (ch.isalnum() or ch == "_")
    if cat == "d":
        return ch.isdecimal()
    if cat == "D":
        return not ch.isdecimal()
    if cat == "s":
        return ch.isspace()
    return not ch.isspace()


_CLASS_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v", "a": "\a", "b": "\b"}


def _class_escape_char(body: str, index: int) -> tuple[str, int] | None:
    """Decode the single-character escape at ``body[index]`` (which holds a backslash)."""

    if index + 1 >= len(body):
        return None
    nxt = body[index + 1]
    if nxt in _CLASS_SIMPLE_ESCAPES:
        return _CLASS_SIMPLE_ESCAPES[nxt], index + 2
    if nxt in "xuU":
        width = {"x": 2, "u": 4, "U": 8}[nxt]
        digits = body[index + 2 : index + 2 + width]
        if len(digits) == width and all(c in "0123456789abcdefABCDEF" for c in digits):
            value = int(digits, 16)
            if value <= 0x10FFFF:
                return chr(value), index + 2 + width
    return nxt, index + 2


def _class_covers_digits(body: str) -> bool:
    """True when a non-negated class body matches every ASCII digit 0-9."""

    covered: set[str] = set()

    def add_range(value: str, high: str) -> None:
        if len(value) == 1 and len(high) == 1 and ord(value) <= ord(high):
            low_code = max(ord("0"), ord(value))
            high_code = min(ord("9"), ord(high))
            for code in range(low_code, high_code + 1):
                covered.add(chr(code))

    index = 0
    n = len(body)
    while index < n:
        ch = body[index]
        if ch == "\\" and index + 1 < n:
            nxt = body[index + 1]
            if nxt == "d":
                return True
            if nxt in "wdsDWS":
                index += 2
                continue
            decoded = _class_escape_char(body, index)
            if decoded is None:
                return False
            value, index = decoded
        else:
            value = ch
            index += 1
        if index + 1 < n and body[index] == "-" and body[index + 1] != "]":
            following = body[index + 1]
            if following == "\\":
                upper = _class_escape_char(body, index + 1)
            elif following not in "wdsWDS\\":
                upper = (following, index + 2)
            else:
                upper = None
            if upper is not None:
                high, index = upper
                add_range(value, high)
                continue
        if len(value) == 1 and "0" <= value <= "9":
            covered.add(value)
    return len(covered) == 10


def _class_overlaps_cat(class_text: str, cat: str) -> bool:
    """True when the bracket class in ``class_text`` can match a character in ``\\<cat>``."""

    body = class_text[1:-1] if class_text.endswith("]") else class_text[1:]
    if body.startswith("^"):
        rest = body[1:]
        if len(rest) == 2 and rest[0] == "\\" and rest[1] in "wdsWDS":
            # [^\w] is exactly \W, [^\W] is \w, and so on.
            return _cat_overlap(rest[1].swapcase(), cat)
        if cat == "d" and _class_covers_digits(rest):
            return False
        return True
    index = 0
    n = len(body)
    while index < n:
        ch = body[index]
        if ch == "\\" and index + 1 < n:
            nxt = body[index + 1]
            if nxt in "wdsWDS":
                if _cat_overlap(nxt, cat):
                    return True
                index += 2
                continue
            decoded = _class_escape_char(body, index)
            if decoded is None:
                return True
            value, index = decoded
        else:
            value = ch
            index += 1
        # a-z style range: check the code points it spans.
        if index + 1 < n and body[index] == "-" and body[index + 1] != "]":
            following = body[index + 1]
            if following == "\\":
                upper = _class_escape_char(body, index + 1)
            elif following not in "wdsWDS\\":
                upper = (following, index + 2)
            else:
                upper = None
            if upper is not None and len(value) == 1 and len(upper[0]) == 1 and ord(value) <= ord(upper[0]):
                high, index = upper
                low_code, high_code = ord(value), ord(high)
                if high_code - low_code > 4096:
                    return True  # huge range; conservatively overlaps
                if any(_cat_matches_char(cat, chr(code)) for code in range(low_code, high_code + 1)):
                    return True
                continue
        if _cat_matches_char(cat, value):
            return True
    return False


def _class_text_matches_char(class_text: str, ch: str) -> bool:
    """True when the bracket class in ``class_text`` matches the character ``ch``."""

    try:
        compiled = re.compile(class_text)
    except Exception:  # re.error, RecursionError, OverflowError, ...
        return True
    return compiled.fullmatch(ch) is not None


def _class_member_chars(class_text: str) -> list[str]:
    """Characters worth probing for a bracket class: members and range edges.

    The fixed probe set only covers ASCII plus a few non-ASCII code points, so
    two overlapping non-ASCII ranges such as ``[α-ω]`` and ``[β-ψ]`` shared no
    probe and looked disjoint. Literals, decoded escapes and range endpoints
    from the class itself are real candidates; for ranges, the points just
    inside and just outside both ends are added too, because two ranges
    overlap only at (or around) one of their ends.
    """

    body = class_text[1:-1] if class_text.endswith("]") else class_text[1:]
    if body.startswith("^"):
        body = body[1:]
    chars: list[str] = []

    def add(char: str) -> None:
        if len(char) != 1:
            return
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF or char in chars:
            return
        chars.append(char)

    def add_range(low: str, high: str) -> None:
        low_code, high_code = ord(low), ord(high)
        for code in (low_code, high_code, low_code + 1, high_code - 1, low_code - 1, high_code + 1):
            if 0 <= code <= 0x10FFFF:
                add(chr(code))

    index = 0
    n = len(body)
    while index < n:
        ch = body[index]
        if ch == "\\" and index + 1 < n:
            nxt = body[index + 1]
            if nxt in "wdsWDS":
                index += 2
                continue
            decoded = _class_escape_char(body, index)
            if decoded is None:
                break
            value, index = decoded
        else:
            value = ch
            index += 1
        add(value)
        if index + 1 < n and body[index] == "-" and body[index + 1] != "]":
            following = body[index + 1]
            upper = None
            if following == "\\":
                upper = _class_escape_char(body, index + 1)
            elif following not in "wdsWDS\\":
                upper = (following, index + 2)
            if upper is not None and len(value) == 1 and len(upper[0]) == 1:
                high, index = upper
                if ord(value) <= ord(high):
                    add_range(value, high)
    return chars


def _classes_overlap(a_text: str, b_text: str) -> bool:
    """True when two bracket classes can match a common character."""

    try:
        a_compiled = re.compile(a_text)
        b_compiled = re.compile(b_text)
    except Exception:
        return True
    probes: list[str] = list(_CLASS_OVERLAP_PROBES)
    probes.extend(_class_member_chars(a_text))
    probes.extend(_class_member_chars(b_text))
    return any(
        a_compiled.fullmatch(ch) is not None and b_compiled.fullmatch(ch) is not None
        for ch in probes
    )


def _is_hex_escape(pattern: str, index: int) -> bool:
    """True when ``pattern[index:]`` starts with a complete hex escape."""

    width = _HEX_ESCAPE_WIDTH[pattern[index + 1]]
    digits = pattern[index + 2 : index + 2 + width]
    return len(digits) == width and all(ch in _HEX_DIGITS for ch in digits)


def _sigs_overlap(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    """Conservative overlap test for adjacent repeated atoms."""

    if a[0] == "any" or b[0] == "any":
        return True
    if a[0] == "cat" and b[0] == "cat":
        return _cat_overlap(a[1], b[1])
    if a[0] == "cat" and b[0] == "class":
        return _class_overlaps_cat(b[1], a[1])
    if a[0] == "class" and b[0] == "cat":
        return _class_overlaps_cat(a[1], b[1])
    if a[0] == "cat" and b[0] == "char":
        return len(b[1]) == 1 and _cat_matches_char(a[1], b[1])
    if a[0] == "char" and b[0] == "cat":
        return len(a[1]) == 1 and _cat_matches_char(b[1], a[1])
    if a == b:
        return True
    if a[0] == "char" and b[0] == "class":
        # Test real class membership ([a-z] contains b) instead of looking
        # for the character inside the class source text.
        return _class_text_matches_char(b[1], a[1]) if len(a[1]) == 1 else a[1] in b[1]
    if a[0] == "class" and b[0] == "char":
        return _class_text_matches_char(a[1], b[1]) if len(b[1]) == 1 else b[1] in a[1]
    if a[0] == "class" and b[0] == "class":
        return _classes_overlap(a[1], b[1])
    return False


def validate_regex_safety(pattern: str) -> None:
    """Reject patterns that can trigger catastrophic backtracking.

    The scanner is iterative (no recursion on pattern nesting) and understands
    escapes, character classes, group extension syntax, inline flags, and
    quantifiers including lazy/possessive suffixes.
    """

    if not isinstance(pattern, str):
        _fail("regex pattern must be a string")
    if len(pattern) > MAX_REGEX_PATTERN_LENGTH:
        _fail(
            f"regex pattern is too long ({len(pattern)} characters; limit {MAX_REGEX_PATTERN_LENGTH})"
        )

    n = len(pattern)
    i = 0
    # Each frame tracks quantifier/alternation flags and the signature of the
    # immediately preceding heavy quantifier (if any) for adjacent-overlap checks.
    stack: list[dict[str, Any]] = [{"quant": False, "alt": False, "prev_heavy": None}]
    last_atom: dict[str, Any] | None = None

    def mark_atom(sig: tuple[str, ...] | None = None, info: dict[str, Any] | None = None) -> None:
        nonlocal last_atom
        frame = stack[-1]
        if last_atom is not None and info is None:
            # A second unconsumed atom ends any adjacency with a prior heavy repeat.
            frame["prev_heavy"] = None
        if info is None:
            frame["quant"] = frame["quant"] or False
            frame["alt"] = frame["alt"] or False
            last_atom = {"quant": False, "alt": False, "sig": sig}
            return
        frame["quant"] = frame["quant"] or info["quant"]
        frame["alt"] = frame["alt"] or info["alt"]
        last_atom = {"quant": info["quant"], "alt": info["alt"], "sig": info.get("sig")}

    while i < n:
        c = pattern[i]

        if c == "\\":
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt and nxt in "123456789":
                _fail(f"backreference \\{nxt} is not allowed (possible catastrophic backtracking)")
            if nxt in "bBAZz":
                mark_atom(None)  # zero-width assertion
                i += 2
            elif nxt and nxt in "wdsWDS":
                mark_atom(("cat", nxt))
                i += 2
            elif nxt in _HEX_ESCAPE_WIDTH and _is_hex_escape(pattern, i):
                width = _HEX_ESCAPE_WIDTH[nxt]
                mark_atom(("char", chr(int(pattern[i + 2 : i + 2 + width], 16))))
                i += 2 + width
            elif nxt in _SIMPLE_CHAR_ESCAPES:
                mark_atom(("char", _SIMPLE_CHAR_ESCAPES[nxt]))
                i += 2
            elif nxt and nxt.isascii() and nxt.isalnum():
                # Unknown letter/digit escape: leave it to re.compile, which
                # rejects it. Keep the raw text so overlap checks stay
                # conservative instead of guessing a character.
                mark_atom(("char", "\\" + nxt))
                i += 2
            elif nxt:
                # Escaped punctuation is that literal character (\. is '.').
                mark_atom(("char", nxt))
                i += 2
            else:
                mark_atom(None)
                i += 2
            continue

        if c == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            closed = False
            while j < n:
                ch = pattern[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "]":
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                _fail("unterminated character class")
            mark_atom(("class", pattern[i:j]))
            i = j
            continue

        if c == "(":
            if pattern.startswith("(?P=", i):
                _fail("named backreferences ((?P=name)) are not allowed (possible catastrophic backtracking)")
            if pattern.startswith("(?#", i):
                end = pattern.find(")", i + 3)
                if end == -1:
                    _fail("unterminated (?#...) comment group")
                i = end + 1
                continue
            j = i + 1
            if j < n and pattern[j] == "?":
                j += 1
                if j >= n:
                    _fail("incomplete group extension")
                ch = pattern[j]
                if ch == "<":
                    if j + 1 < n and pattern[j + 1] in "=!":
                        j += 2
                    else:
                        gt = pattern.find(">", j + 1)
                        if gt == -1:
                            _fail("unterminated lookbehind or group name")
                        j = gt + 1
                elif ch == "P":
                    if j + 1 < n and pattern[j + 1] == "<":
                        gt = pattern.find(">", j + 2)
                        if gt == -1:
                            _fail("unterminated named group")
                        j = gt + 1
                    else:
                        _fail("invalid named group syntax")
                elif ch in ":=!>":
                    j += 1
                else:
                    # Inline flags: (?aiLmsux) or (?aiLmsux:...) or (?aiLmsux-imsx:...)
                    k = j
                    while k < n and pattern[k] not in ":)":
                        k += 1
                    if k >= n:
                        _fail("unterminated group extension")
                    if pattern[k] == ")":
                        # Complete zero-width inline-flag construct; re validates the flags.
                        last_atom = None
                        i = k + 1
                        continue
                    j = k + 1
            stack.append({"quant": False, "alt": False, "prev_heavy": None})
            last_atom = None
            i = j
            continue

        if c == ")":
            if len(stack) == 1:
                _fail("unbalanced parentheses")
            frame = stack.pop()
            info = {"quant": frame["quant"], "alt": frame["alt"], "sig": None}
            parent = stack[-1]
            parent["quant"] = parent["quant"] or info["quant"]
            parent["alt"] = parent["alt"] or info["alt"]
            parent["prev_heavy"] = None
            last_atom = info
            i += 1
            continue

        if c == "|":
            stack[-1]["alt"] = True
            stack[-1]["prev_heavy"] = None
            last_atom = None
            i += 1
            continue

        # Quantifiers and their lazy/possessive suffixes.
        qmax: int | None | object = False  # False means "not a quantifier"
        qend = i
        if c in "*+?":
            if c == "*":
                qmax = None
            elif c == "+":
                qmax = None
            else:
                qmax = 1
            qend = i + 1
            if qend < n and pattern[qend] in "?+":
                qend += 1
        elif c == "{":
            qm = _QUANTIFIER_RE.match(pattern, i)
            # "{}" is a literal in re, only a digit or a comma makes it a quantifier.
            if qm and (qm.group(1) or qm.group(2) is not None):
                low_s, high_s = qm.group(1), qm.group(2)
                if len(low_s) > MAX_REGEX_REPEAT_DIGITS or (high_s and len(high_s) > MAX_REGEX_REPEAT_DIGITS):
                    _fail("repetition count in regex is too large")
                low = int(low_s) if low_s else 0
                if high_s is None:
                    high: int | None = low
                elif high_s == "":
                    high = None
                else:
                    high = int(high_s)
                    if high < low:
                        _fail("invalid repetition range in regex (max < min)")
                if low > MAX_REGEX_REPEAT or (high is not None and high > MAX_REGEX_REPEAT):
                    _fail(f"repetition count exceeds limit {MAX_REGEX_REPEAT}")
                qmax = high
                qend = qm.end()
                if qend < n and pattern[qend] in "?+":
                    qend += 1

        if qmax is not False:
            if last_atom is None:
                _fail("quantifier has nothing to repeat")
            repeating = qmax is None or (isinstance(qmax, int) and qmax >= 2)
            if repeating and (last_atom["quant"] or last_atom["alt"]):
                _fail(
                    "nested or ambiguous quantifier is not allowed "
                    "(possible catastrophic backtracking)"
                )
            heavy = qmax is None or (isinstance(qmax, int) and qmax >= HEAVY_REPEAT_THRESHOLD)
            frame = stack[-1]
            sig = last_atom.get("sig")
            if heavy and sig is not None and frame["prev_heavy"] is not None:
                if _sigs_overlap(sig, frame["prev_heavy"]):
                    _fail(
                        "adjacent overlapping repetitions are not allowed "
                        "(possible catastrophic backtracking)"
                    )
            frame["quant"] = True
            frame["prev_heavy"] = sig if heavy else None
            last_atom = None
            i = qend
            continue

        # Ordinary literal / dot / anchor / brace atom.
        mark_atom(("any",) if c == "." else ("char", c))
        i += 1

    if len(stack) != 1:
        _fail("unbalanced parentheses")


def compile_safe_regex(pattern: str, flags: int = 0) -> re.Pattern[str]:
    """Validate and compile *pattern*, raising RegexSafetyError on any failure."""

    validate_regex_safety(pattern)
    try:
        return re.compile(pattern, flags)
    except Exception as exc:  # re.error, RecursionError, OverflowError, ValueError, ...
        raise RegexSafetyError(f"invalid regular expression: {exc}") from exc
