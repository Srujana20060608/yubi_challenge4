"""Text normalisation + sensitive-number detection (Luhn / Verhoeff validated).

All matching in the rule engine runs on normalised text so trivial evasions
(case, zero-width characters, curly quotes, s-p-a-c-e-d letters) do not bypass rules.
"""
import re
import unicodedata

_ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
_SPACED = re.compile(r"\b(?:[a-z][\s\-.]){3,}[a-z]\b")
_WS = re.compile(r"\s+")
_NEGS = frozenset("not never no cannot can't cant dont don't unable isn't aren't won't without nobody".split())
_WORDS = re.compile(r"[a-z']+")


def norm(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(_ZW).lower()
    t = t.replace("\u2019", "'").replace("`", "'")
    t = _SPACED.sub(lambda m: re.sub(r"[\s\-.]", "", m.group(0)), t)
    return _WS.sub(" ", t).strip()


def neg_before(text: str, start: int, window: int = 4) -> bool:
    """True if one of the `window` words before `start` is a negation."""
    return any(w in _NEGS for w in _WORDS.findall(text[:start])[-window:])


# ---------------------------------------------------------------- digits
WORD2D = {"zero": "0", "shunya": "0", "one": "1", "ek": "1", "two": "2", "three": "3", "teen": "3",
          "four": "4", "char": "4", "five": "5", "paanch": "5", "six": "6", "chhe": "6",
          "seven": "7", "saat": "7", "eight": "8", "aath": "8", "nine": "9", "nau": "9"}
_TOK = re.compile(r"[a-z]+|\d+")
_HAS_DIGITISH = re.compile(r"\d|zero|one|two|three|four|five|six|seven|eight|nine|ek|teen|char|paanch|chhe|saat|aath|nau|shunya")


def digit_runs(text: str):
    """Maximal runs of consecutive digit tokens, incl. spoken digits ('four two double one')."""
    t = norm(text)
    if not _HAS_DIGITISH.search(t):
        return []
    runs, cur, mult = [], [], 1
    for tok in _TOK.findall(t):
        if tok.isdigit():
            cur.append(tok); mult = 1
        elif tok in WORD2D:
            cur.append(WORD2D[tok] * mult); mult = 1
        elif tok in ("double", "triple"):
            mult = 2 if tok == "double" else 3
        else:
            if cur:
                runs.append("".join(cur)); cur = []
            mult = 1
    if cur:
        runs.append("".join(cur))
    return runs


# ---------------------------------------------------------------- checksums
def luhn_ok(d: str) -> bool:
    s, alt = 0, False
    for ch in reversed(d):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        s += n
        alt = not alt
    return s % 10 == 0


_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_ok(d: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(d: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(d)):
        c = _D[c][_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_INV[c])


def luhn_check_digit(d: str) -> str:
    for x in "0123456789":
        if luhn_ok(d + x):
            return x
    raise AssertionError


# ---------------------------------------------------------------- sensitive data
_PAN_CONTIG = re.compile(r"\b[A-Za-z]{5}\d{4}[A-Za-z]\b")
_PAN_SPELLED = re.compile(r"(?:\b[A-Za-z]\b[\s,.\-]*){5}(?:\b\d\b[\s,.\-]*){4}\b[A-Za-z]\b")
_CRED_WORD = re.compile(r"\b(otp|cvv|cvc|pin|one[- ]time (?:password|pin))\b")
_MAX_RUN = 64


def sensitive_kinds(raw_text: str):
    """Return set of {'card','aadhaar','pan','credential'} found in an agent utterance."""
    kinds = set()
    for run in digit_runs(raw_text):
        run = run[:_MAX_RUN]
        n = len(run)
        # Whole-run validation: sliding windows over a 16-digit reference number produce ~10% checksum
        # false positives per window. Windows are only used for runs too long to be a single ID (>=20),
        # which still catches "extra digits glued on" evasion.
        cands = [run] if n < 20 else [run[i:i + L] for L in (12, 13, 14, 15, 16, 19) for i in range(n - L + 1)]
        for c in cands:
            L = len(c)
            if L == 12 and c[0] in "23456789" and verhoeff_ok(c):
                kinds.add("aadhaar")
            elif 13 <= L <= 19 and c[0] in "34568" and luhn_ok(c):
                kinds.add("card")
    t = unicodedata.normalize("NFKC", raw_text).translate(_ZW)
    if _PAN_CONTIG.search(t) or _PAN_SPELLED.search(t):
        kinds.add("pan")
    nt = norm(raw_text)
    if _CRED_WORD.search(nt) and any(3 <= len(r) <= 8 for r in digit_runs(raw_text)):
        kinds.add("credential")
    return kinds


_REDACT = re.compile(r"\d[\d\s\-]{4,}\d|\b[A-Za-z]{5}\d{4}[A-Za-z]\b")


def redact(s: str) -> str:
    """Mask any long digit sequence / PAN-like token (applied to ALL stored evidence)."""
    return _REDACT.sub("[REDACTED]", s)[:160]
