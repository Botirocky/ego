import csv
import ipaddress
import json
import random
import re
import textwrap
import unicodedata
from collections import Counter

from ..tool import ToolError, choice, line, number, required, table, text, tool

MORSE = {"a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.", "g": "--.", "h": "....", "i": "..", "j": ".---",
         "k": "-.-", "l": ".-..", "m": "--", "n": "-.", "o": "---", "p": ".--.", "q": "--.-", "r": ".-.", "s": "...", "t": "-",
         "u": "..-", "v": "...-", "w": ".--", "x": "-..-", "y": "-.--", "z": "--..", "0": "-----", "1": ".----", "2": "..---",
         "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.", ".": ".-.-.-",
         ",": "--..--", "?": "..--..", "!": "-.-.--", "/": "-..-.", "@": ".--.-.", "-": "-....-", "(": "-.--.", ")": "-.--.-"}
LOREM = ["lorem", "ipsum", "dolor", "sit", "amet", "consectetur", "adipiscing", "elit", "sed", "do", "eiusmod", "tempor", "incididunt", "ut", "labore", "et", "dolore", "magna", "aliqua", "ut", "enim", "ad", "minim", "veniam", "quis", "nostrud", "exercitation", "ullamco", "laboris", "nisi", "ut", "aliquip", "ex", "ea", "commodo", "consequat", "duis", "aute", "irure", "dolor", "in", "reprehenderit", "in", "voluptate", "velit", "esse", "cillum", "dolore", "eu", "fugiat", "nulla", "pariatur", "excepteur", "sint", "occaecat", "cupidatat", "non", "proident", "sunt", "in", "culpa", "qui", "officia", "deserunt", "mollit", "anim", "id", "est", "laborum"]

@tool("regex", "sieve", "Regex tester", "text", "Every match with its groups and position",
      line("pattern", "Pattern"), text("data", "Text"), choice("flags", "Flags", "none", "ignore case", "multiline", "both"))
def regex(pattern, data, flags):
    f = {"none": 0, "ignore case": re.IGNORECASE, "multiline": re.MULTILINE, "both": re.IGNORECASE | re.MULTILINE}[flags]
    try:
        rx = re.compile(required(pattern, "pattern"), f)
    except re.error as e:
        raise ToolError(f"Invalid pattern: {e}") from None
    rows = []
    for i, m in enumerate(rx.finditer(data)):
        if i >= 500:
            break
        groups = " | ".join(f"{k}={v}" for k, v in m.groupdict().items()) or " | ".join(map(str, m.groups()))
        rows.append((i + 1, f"{m.start()}–{m.end()}", m.group()[:60], groups[:60]))
    return f"{len(rows)} matches\n\n" + table(rows, ("#", "span", "match", "groups")) if rows else "No match"

def _words(s: str) -> list[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    return [w for w in re.split(r"[^A-Za-z0-9]+", unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()) if w]

@tool("case", "shape", "Case converter", "text", "camelCase, snake_case, kebab-case, Title Case and more at once", line("data", "Text"))
def case(data):
    w = _words(required(data, "text"))
    if not w:
        raise ToolError("No letters or digits to convert")
    low = [x.lower() for x in w]
    return table([("camelCase", low[0] + "".join(x.capitalize() for x in low[1:])), ("PascalCase", "".join(x.capitalize() for x in low)),
                  ("snake_case", "_".join(low)), ("SCREAMING_SNAKE", "_".join(low).upper()), ("kebab-case", "-".join(low)),
                  ("Title Case", " ".join(x.capitalize() for x in low)), ("Sentence case", " ".join(low).capitalize()),
                  ("dot.case", ".".join(low)), ("slug", "-".join(low))])

@tool("text-stats", "measure", "Text statistics", "text", "Characters, words, lines, reading time, most used words", text("data", "Text"))
def text_stats(data):
    words = re.findall(r"\w+", data.lower())
    common = Counter(w for w in words if len(w) > 3).most_common(10)
    rows = [("characters", len(data)), ("without spaces", len(re.sub(r"\s", "", data))), ("words", len(words)),
            ("unique words", len(set(words))), ("lines", len(data.splitlines())), ("sentences", len(re.findall(r"[.!?]+(\s|$)", data))),
            ("bytes (UTF-8)", len(data.encode())), ("reading time", f"{max(1, round(len(words) / 230))} min")]
    return table(rows) + ("\n\nMost used\n" + table(common) if common else "")

@tool("text-binary", "bits", "Text to binary", "text", "Text as bits and back", text("data", "Text or bits"), choice("mode", "Mode", "encode", "decode"))
def text_binary(data, mode):
    if mode == "encode":
        return " ".join(f"{b:08b}" for b in data.encode())
    bits = re.sub(r"[^01]", "", data)
    if len(bits) % 8:
        raise ToolError("The number of bits is not a multiple of 8")
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)).decode(errors="replace")

@tool("escape", "escape", "String escaping", "text", "As a JSON, Python, shell, regex and HTML string", text("data", "Text"))
def escape(data):
    import html
    import shlex

    return table([("JSON", json.dumps(data, ensure_ascii=False)), ("JSON ASCII", json.dumps(data)), ("Python", repr(data)),
                  ("shell", shlex.quote(data)), ("regex", re.escape(data)), ("HTML", html.escape(data))])

@tool("sort-lines", "order", "Sort lines", "text", "Alphabetical, natural, numeric, by length, reversed or shuffled",
      text("data", "Lines"), choice("mode", "Order", "alphabetical", "natural", "numeric", "length", "reverse", "shuffle"),
      choice("unique", "Duplicates", "keep", "remove"))
def sort_lines(data, mode, unique):
    lines = data.splitlines()
    if unique == "remove":
        lines = list(dict.fromkeys(lines))

    def num(s):
        m = re.search(r"-?\d+(?:\.\d+)?", s)
        return (0, float(m[0])) if m else (1, 0.0)

    def nat(s):
        return [(0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in re.split(r"(\d+)", s)]

    if mode == "shuffle":
        random.SystemRandom().shuffle(lines)
        return "\n".join(lines)
    key = {"alphabetical": str.casefold, "natural": nat, "numeric": num, "length": len, "reverse": None}[mode]
    return "\n".join(lines[::-1] if mode == "reverse" else sorted(lines, key=key))

@tool("replace", "swap", "Find and replace", "text", "Plain or regex replace with a count of changes",
      text("data", "Text"), line("find", "Find"), line("repl", "Replace with"), choice("mode", "Mode", "plain", "regex", "regex, ignore case"))
def replace(data, find, repl, mode):
    required(find, "find")
    if mode == "plain":
        n = data.count(find)
        out = data.replace(find, repl)
    else:
        try:
            out, n = re.subn(find, repl, data, flags=re.IGNORECASE if "ignore" in mode else 0)
        except re.error as e:
            raise ToolError(f"Invalid pattern or replacement: {e}") from None
    return f"{n} replacements\n\n{out}"

BLOCK = {
    "A": ("█▀▀█", "█▀▀█", "▀  ▀"), "B": ("█▀▀▄", "█▀▀▄", "▀▀▀ "), "C": ("█▀▀▀", "█   ", "▀▀▀▀"), "D": ("█▀▀▄", "█  █", "▀▀▀ "),
    "E": ("█▀▀▀", "█▀▀ ", "▀▀▀▀"), "F": ("█▀▀▀", "█▀▀ ", "▀   "), "G": ("█▀▀▀", "█ ▀█", "▀▀▀▀"), "H": ("█  █", "█▀▀█", "▀  ▀"),
    "I": ("▀█▀", " █ ", "▀▀▀"), "J": ("   █", "█  █", "▀▀▀▀"), "K": ("█ ▄▀", "█▀▄ ", "▀  ▀"), "L": ("█   ", "█   ", "▀▀▀▀"),
    "M": ("█▄ ▄█", "█ ▀ █", "▀   ▀"), "N": ("█▄  █", "█ ▀▄█", "▀   ▀"), "O": ("█▀▀█", "█  █", "▀▀▀▀"), "P": ("█▀▀█", "█▀▀▀", "▀   "),
    "Q": ("█▀▀█", "█ ▀▄", "▀▀ ▀"), "R": ("█▀▀█", "█▀█▀", "▀  ▀"), "S": ("█▀▀▀", "▀▀▀█", "▀▀▀▀"), "T": ("▀█▀", " █ ", " ▀ "),
    "U": ("█  █", "█  █", "▀▀▀▀"), "V": ("█   █", " █ █ ", "  ▀  "), "W": ("█ ▄ █", "█▀ ▀█", "▀   ▀"), "X": ("▀▄ ▄▀", " ▄▀▄ ", "▀   ▀"),
    "Y": ("█   █", " ▀█▀ ", "  ▀  "), "Z": ("▀▀▀█", " ▄▀ ", "▀▀▀▀"),
    "0": ("█▀▀█", "█▄▀█", "▀▀▀▀"), "1": ("▄█ ", " █ ", "▀▀▀"), "2": ("▀▀▀█", "█▀▀▀", "▀▀▀▀"), "3": ("▀▀▀█", " ▀▀█", "▀▀▀▀"),
    "4": ("█  █", "▀▀▀█", "   ▀"), "5": ("█▀▀▀", "▀▀▀▄", "▀▀▀ "), "6": ("█▀▀▀", "█▀▀█", "▀▀▀▀"), "7": ("▀▀▀█", "  █ ", "  ▀ "),
    "8": ("█▀▀█", "█▀▀█", "▀▀▀▀"), "9": ("█▀▀█", "▀▀▀█", "▀▀▀▀"),
    " ": ("  ", "  ", "  "), ".": (" ", " ", "▀"), ",": (" ", " ", "▄"), "!": ("█", "▀", "▀"), "?": ("▀▀█", " █▀", " ▀ "),
    "-": ("   ", "▀▀▀", "   "), "_": ("   ", "   ", "▀▀▀"), ":": (" ", "▀", "▀"), "/": ("  █", " █ ", "▀  "), "'": ("█", " ", " "),
}

INVISIBLE = {
    0x00AD: "soft hyphen", 0x034F: "combining grapheme joiner", 0x061C: "Arabic letter mark", 0x115F: "Hangul filler", 0x1160: "Hangul filler",
    0x180E: "Mongolian vowel separator", 0x200B: "zero width space", 0x200C: "zero width non-joiner", 0x200D: "zero width joiner",
    0x200E: "left-to-right mark", 0x200F: "right-to-left mark", 0x202A: "bidi embedding (LRE)", 0x202B: "bidi embedding (RLE)",
    0x202C: "bidi pop (PDF)", 0x202D: "bidi override (LRO)", 0x202E: "bidi override (RLO)", 0x2060: "word joiner", 0x2061: "invisible function",
    0x2062: "invisible times", 0x2063: "invisible separator", 0x2064: "invisible plus", 0x2066: "bidi isolate (LRI)",
    0x2067: "bidi isolate (RLI)", 0x2068: "bidi isolate (FSI)", 0x2069: "bidi pop isolate (PDI)", 0x3164: "Hangul filler", 0xFEFF: "byte order mark / ZWNBSP",
    0xFFA0: "halfwidth Hangul filler",
}
ODD_SPACES = {0x00A0: "no-break space", 0x2007: "figure space", 0x202F: "narrow no-break space", 0x2000: "en quad", 0x2001: "em quad",
              0x2002: "en space", 0x2003: "em space", 0x2004: "three-per-em space", 0x2005: "four-per-em space", 0x2006: "six-per-em space",
              0x2008: "punctuation space", 0x2009: "thin space", 0x200A: "hair space", 0x205F: "math space", 0x3000: "ideographic space"}
LOOKALIKE = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
             "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
             "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "Α": "A", "Β": "B", "Ε": "E",
             "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X"}

def _hidden_kind(ch: str) -> str | None:
    cp = ord(ch)
    if cp in INVISIBLE:
        return INVISIBLE[cp]
    if cp in ODD_SPACES:
        return ODD_SPACES[cp]
    if 0xE0000 <= cp <= 0xE007F:
        return "tag character (hidden ASCII)"
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return "variation selector"
    if unicodedata.category(ch) == "Cc" and ch not in "\n\r\t":
        return "control character"
    if 0xE000 <= cp <= 0xF8FF:
        return "private use"
    return None

@tool("hidden-chars", "ghost", "Hidden characters", "text",
      "Zero-width, bidi, tag and look-alike characters hiding in text, with a cleaned copy (Trojan Source, ASCII smuggling, homoglyphs)",
      text("data", "Text"))
def hidden_chars(data):
    if not data:
        raise ToolError("Missing: text")
    rows, kinds, cleaned, tags = [], Counter(), [], []
    for ln, line_text in enumerate(data.split("\n"), 1):
        words = re.findall(r"\w+", line_text)
        mixed = {w for w in words if any(c in LOOKALIKE for c in w) and re.search(r"[A-Za-z]", w)}
        for col, ch in enumerate(line_text, 1):
            kind = _hidden_kind(ch)
            if kind:
                kinds[kind] += 1
                if kind.startswith("tag"):
                    tags.append(chr(ord(ch) - 0xE0000) if 0xE0020 <= ord(ch) <= 0xE007E else "")
                if rows and rows[-1][0] == ln and rows[-1][2] == col - 1 and rows[-1][4] == kind:
                    rows[-1][2], rows[-1][3] = col, rows[-1][3] + 1
                elif len(rows) < 300:
                    rows.append([ln, col, col, 1, kind, f"U+{ord(ch):04X}"])
                cleaned.append(" " if ord(ch) in ODD_SPACES else "")
                continue
            cleaned.append(LOOKALIKE.get(ch, ch) if any(ch in w for w in mixed) and ch in LOOKALIKE else ch)
        for w in mixed:
            kinds["look-alike letters mixed into a Latin word"] += 1
            if len(rows) < 300:
                fakes = ", ".join(f"{c}=U+{ord(c):04X} ({unicodedata.name(c, '?').title()})" for c in dict.fromkeys(w) if c in LOOKALIKE)
                rows.append([ln, 0, 0, 0, f"looks like “{''.join(LOOKALIKE.get(c, c) for c in w)}”: {fakes}", w])
        cleaned.append("\n")
    if not rows:
        return "Clean: no hidden, invisible or look-alike characters"
    summary = table(sorted(kinds.items(), key=lambda kv: -kv[1]), ("found", "count"))
    shown = [(f"{ln}" if not a else f"{ln}:{a}" + (f"–{b}" if b > a else ""), what + (f" ×{n}" if n > 1 else ""), kind)
             for ln, a, b, n, kind, what in rows]
    out = f"{sum(kinds.values())} suspicious characters\n\n{summary}\n\n{table(shown, ('where', 'what', 'kind'))}"
    if any(k.startswith("bidi") for k in kinds):
        out += "\n\nBidi controls can make code look different from what runs (Trojan Source, CVE-2021-42574)."
    hidden = "".join(tags).strip()
    if hidden:
        out += f"\n\nHidden message in tag characters:\n{hidden}"
    return out + "\n\nCleaned\n" + "".join(cleaned)[:-1]

NATO = {"a": "Alfa", "b": "Bravo", "c": "Charlie", "d": "Delta", "e": "Echo", "f": "Foxtrot", "g": "Golf", "h": "Hotel", "i": "India",
        "j": "Juliett", "k": "Kilo", "l": "Lima", "m": "Mike", "n": "November", "o": "Oscar", "p": "Papa", "q": "Quebec", "r": "Romeo",
        "s": "Sierra", "t": "Tango", "u": "Uniform", "v": "Victor", "w": "Whiskey", "x": "X-ray", "y": "Yankee", "z": "Zulu", "0": "Zero",
        "1": "One", "2": "Two", "3": "Three", "4": "Four", "5": "Five", "6": "Six", "7": "Seven", "8": "Eight", "9": "Niner", "-": "Dash",
        ".": "Stop", "@": "At", "_": "Underscore", "/": "Slash"}

SLUG_MAP = str.maketrans({"ß": "ss", "æ": "ae", "Æ": "AE", "ø": "o", "Ø": "O", "đ": "d", "Đ": "D", "ł": "l", "Ł": "L", "þ": "th", "&": " and "})

@tool("word-frequency", "harvest", "Word frequency", "text", "The most used words in a text with counts and share, common filler words skipped if you like",
      text("data", "Text"), line("top", "How many", "25"), choice("filler", "Filler words", "skip", "keep"))
def word_frequency(data, top, filler):
    n = number(top, "how many", 1, 500)
    words = [w.lower() for w in re.findall(r"[^\W\d_]+(?:['’-][^\W\d_]+)*", required(data, "text"))]
    if not words:
        raise ToolError("No words found")
    counts = Counter(w for w in words if filler == "keep" or w not in FILLER)
    if not counts:
        raise ToolError("Only filler words left; set Filler words to keep")
    total = sum(counts.values())
    rows = [(i + 1, w, c, f"{c / total:.1%}") for i, (w, c) in enumerate(counts.most_common(n))]
    head = f"{len(words)} words, {len(set(words))} different, longest: {max(words, key=len)}\n\n"
    return head + table(rows, ("#", "word", "count", "share"))

FILLER = set("a an the and or but if then so of to in on at by for with from as is are was were be been being it its this that these those "
             "i you he she we they me him her us them my your his our their not no do does did have has had will would can could "
             "there here what which who when where how all any some just than too very also into about up out over".split())

def _syllables(w: str) -> int:
    w = w.lower()
    n = len(re.findall(r"[aeiouy]+", w))
    if w.endswith("e") and not w.endswith(("le", "ee")) and n > 1:
        n -= 1
    return max(n, 1)

CC_TYPES = ("feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert")

ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
TENS = "_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()
SCALES = ["", "thousand", "million", "billion", "trillion", "quadrillion", "quintillion"]

def _spell(n: int) -> str:
    if n < 20:
        return ONES[n]
    if n < 100:
        return TENS[n // 10] + ("-" + ONES[n % 10] if n % 10 else "")
    if n < 1000:
        return ONES[n // 100] + " hundred" + (" " + _spell(n % 100) if n % 100 else "")
    parts, i = [], 0
    while n:
        n, r = divmod(n, 1000)
        if r:
            parts.insert(0, _spell(r) + (" " + SCALES[i] if i else ""))
        i += 1
    return " ".join(parts)

def _ordinal(w: str) -> str:
    last = re.split(r"[ -]", w)[-1]
    irregular = {"one": "first", "two": "second", "three": "third", "five": "fifth", "eight": "eighth", "nine": "ninth", "twelve": "twelfth"}
    new = irregular.get(last) or (last[:-1] + "ieth" if last.endswith("y") else last + "th")
    return w[: len(w) - len(last)] + new

INDICATORS = [
    ("URL", re.compile(r"\b(?:https?|ftp)://[^\s<>\"'()]+", re.I)),
    ("e-mail", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b", re.I)),
    ("IPv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("IPv6", re.compile(r"(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])", re.I)),
    ("MAC", re.compile(r"\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b", re.I)),
    ("SHA-256", re.compile(r"\b[0-9a-f]{64}\b", re.I)),
    ("SHA-1", re.compile(r"\b[0-9a-f]{40}\b", re.I)),
    ("MD5", re.compile(r"\b[0-9a-f]{32}\b", re.I)),
    ("CVE", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("domain", re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|hu|de|uk|ru|cn|info|xyz|top|online|site|biz|co|me|tk|ly|gov|edu|eu|lan|local)\b", re.I)),
]

@tool("extract", "trawl", "Extract indicators", "text", "Pull every URL, e-mail, IP, MAC, hash, CVE and domain out of a log or report, defanged ones too",
      text("data", "Text"))
def extract(data):
    src = required(data, "text")
    src = re.sub(r"\bhxxp", "http", src, flags=re.I)
    src = re.sub(r"\[(\.|dot)\]|\((\.|dot)\)|\{\.\}", ".", src, flags=re.I).replace("[@]", "@").replace("[:]", ":").replace("[at]", "@")
    found, taken = {}, []
    for name, rx in INDICATORS:
        hits = []
        for m in rx.finditer(src):
            if any(a <= m.start() < b for a, b in taken):
                continue
            v = m.group(0).rstrip(".,;:")
            if name == "IPv6":
                if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", v, re.I):
                    continue
                try:
                    ipaddress.IPv6Address(v)
                except ValueError:
                    continue
            hits.append(v.lower() if name not in ("URL",) else v)
            if name in ("URL", "e-mail"):
                taken.append(m.span())
        if hits:
            found[name] = list(dict.fromkeys(hits))
    if not found:
        return "Nothing found"
    out = []
    for name, vals in found.items():
        out.append(f"{name} ({len(vals)})\n" + "\n".join(f"  {v}" for v in vals[:200]) + (f"\n  … {len(vals) - 200} more" if len(vals) > 200 else ""))
    return "\n\n".join(out)

def _lev(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def _jaro_winkler(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    r = max(len(a), len(b)) // 2 - 1
    ma, mb = [False] * len(a), [False] * len(b)
    m = 0
    for i, c in enumerate(a):
        for j in range(max(0, i - r), min(len(b), i + r + 1)):
            if not mb[j] and b[j] == c:
                ma[i] = mb[j] = True
                m += 1
                break
    if not m:
        return 0.0
    sa = [c for c, f in zip(a, ma) if f]
    sb = [c for c, f in zip(b, mb) if f]
    t = sum(x != y for x, y in zip(sa, sb)) / 2
    j = (m / len(a) + m / len(b) + (m - t) / m) / 3
    p = 0
    for x, y in zip(a[:4], b[:4]):
        if x != y:
            break
        p += 1
    return j + p * 0.1 * (1 - j)

SUB_TIME = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})[,.](\d{3})")

TRANSLIT = {**dict(zip("абвгдезийклмнопрстуфхцчшщъыьэюяёєіїґ", ["a", "b", "v", "g", "d", "e", "z", "i", "y", "k", "l", "m", "n", "o", "p", "r", "s", "t", "u", "f",
                                                         "kh", "ts", "ch", "sh", "shch", "", "y", "", "e", "yu", "ya", "yo", "ye", "i", "yi", "g"])),
            "ж": "zh",
            **dict(zip("αβγδεζηθικλμνξοπρσςτυφχψω", ["a", "v", "g", "d", "e", "z", "i", "th", "i", "k", "l", "m", "n", "x", "o", "p", "r", "s", "s", "t",
                                                   "y", "f", "ch", "ps", "o"]))}

@tool("html-text", "pulp", "HTML to text", "text", "Readable text from HTML: scripts and styles dropped, headings and lists kept, links listed at the end",
      text("data", "HTML"))
def html_text(data):
    import html as html_lib
    from html.parser import HTMLParser

    src = required(data, "HTML")

    class P(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.out, self.links, self.skip, self.href = [], [], 0, None

        def handle_starttag(self, tag, attrs):
            a = dict(attrs)
            if tag in ("script", "style", "noscript", "template", "svg"):
                self.skip += 1
            elif tag in ("p", "div", "section", "article", "tr", "br", "table", "ul", "ol"):
                self.out.append("\n")
            elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
                self.out.append("\n\n" + "#" * int(tag[1]) + " ")
            elif tag == "li":
                self.out.append("\n- ")
            elif tag in ("td", "th"):
                self.out.append(" | ")
            elif tag == "a" and a.get("href") and not a["href"].startswith(("#", "javascript:")):
                self.href = a["href"]
            elif tag == "img" and a.get("alt"):
                self.out.append(f"[image: {a['alt']}]")

        def handle_endtag(self, tag):
            if tag in ("script", "style", "noscript", "template", "svg"):
                self.skip = max(0, self.skip - 1)
            elif tag in ("p", "h1", "h2", "h3", "h4", "h5", "h6", "table"):
                self.out.append("\n")
            elif tag == "a" and self.href:
                if self.href not in self.links:
                    self.links.append(self.href)
                self.out.append(f" [{self.links.index(self.href) + 1}]")
                self.href = None

        def handle_data(self, d):
            if not self.skip:
                self.out.append(re.sub(r"\s+", " ", d))

    p = P()
    p.feed(src)
    p.close()
    body = "".join(p.out)
    body = "\n".join(ln.strip() for ln in body.splitlines())
    body = re.sub(r"\n{3,}", "\n\n", body).strip()
    if p.links:
        body += "\n\nLinks\n" + "\n".join(f"[{i}] {html_lib.unescape(h)}" for i, h in enumerate(p.links, 1))
    return body or "No text in this HTML"

def _luhn_ok(digits):
    s = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        s += n - 9 if n > 9 else n
    return s % 10 == 0

def _iban_ok(v):
    v = v.replace(" ", "")
    n = "".join(str(int(c, 36)) for c in v[4:] + v[:4])
    return 15 <= len(v) <= 34 and int(n) % 97 == 1

def _ip6_ok(v):
    try:
        ipaddress.IPv6Address(v)
    except ValueError:
        return False
    return True

@tool("redact", "blackout", "Redact", "text", "Hide e-mails, IPs, MACs, phone numbers, IBANs, card numbers, tokens, passwords and home folders before sharing a log",
      text("data", "Text or log"), choice("style", "Replace with", "numbered labels", "asterisks"))
def redact(data, style):
    from .machine import SECRETS

    src = required(data, "text")
    rules = [("URL-LOGIN", re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"), None),
             ("SECRET", re.compile(r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey)[\"']?\s?[=:]\s?[\"']?)([^\s\"',;]{4,})"), None),
             ("JWT", re.compile(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}"), None),
             *[(kind.upper().replace(" ", "-"), rx, None) for rx, kind in SECRETS if "PRIVATE" not in rx.pattern],
             ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), None),
             ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), _iban_ok),
             ("CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), lambda v: _luhn_ok(re.sub(r"\D", "", v))),
             ("MAC", re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b"), None),
             ("IPV6", re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])"), _ip6_ok),
             ("IP", re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"), None),
             ("PHONE", re.compile(r"(?<![\w+])(?:\+\d{1,3}|06)[ -]?\(?\d{1,3}\)?(?:[ -]?\d{2,4}){2,4}\b"), None),
             ("USER", re.compile(r"(?<=/home/)[^/\s]+|(?<=\\Users\\)[^\\\s]+"), None)]
    seen, counts = {}, Counter()

    def sub(kind, check):
        def go(m):
            keep, v = (m.group(1), m.group(2)) if m.re.groups == 2 else ("", m.group(0))
            if v.startswith("[") or (check and not check(v)):
                return m.group(0)
            counts[kind] += 1
            if style == "asterisks":
                return keep + "*" * min(len(v), 12)
            key = (kind, v)
            if key not in seen:
                seen[key] = f"[{kind}-{sum(1 for k in seen if k[0] == kind) + 1}]"
            return keep + seen[key]
        return go

    out = src
    if "PRIVATE KEY" in out:
        out, n = re.subn(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", "[PRIVATE-KEY]", out, flags=re.S)
        counts["PRIVATE-KEY"] += n
    for kind, rx, check in rules:
        out = rx.sub(sub(kind, check), out)
    summary = ", ".join(f"{k.lower()} {n}" for k, n in counts.most_common()) or "nothing found"
    return f"{out}\n\nRedacted: {summary}. Read it once more before sharing: names, hostnames and free-text secrets are not caught."

def _split_rows(data: str, sep: str) -> list[list[str]]:
    lines = [ln for ln in data.splitlines() if ln.strip()]
    if sep == "spaces":
        return [ln.split() for ln in lines]
    if sep == "auto":
        try:
            sep = csv.Sniffer().sniff("\n".join(lines[:20]), delimiters=",;\t|").delimiter
        except csv.Error:
            return [ln.split() for ln in lines]
    return [[c.strip() for c in r] for r in csv.reader(lines, delimiter="\t" if sep == "tab" else sep)]



@tool("wordlist", "sifter", "Build a wordlist", "text",
      "Pull a clean, de-duplicated word list out of pasted text (a page, a doc, a profile) for fuzzing or password guessing on targets you are authorized to test",
      text("data", "Source text"), line("minlen", "Shortest word to keep", "4"), choice("case", "Case", "keep", "lowercase"))
def wordlist(data, minlen, case):
    try:
        mn = int(minlen)
    except ValueError:
        raise ToolError("Shortest word must be a whole number") from None
    words = re.findall(r"[A-Za-z0-9_\-]{%d,}" % max(mn, 1), required(data, "text"))
    if case == "lowercase":
        words = [w.lower() for w in words]
    from collections import Counter
    counts = Counter(words)
    ordered = [w for w, _ in counts.most_common()]
    return f"{len(ordered)} unique words from {len(words)} total\n\n" + "\n".join(ordered[:1000]) + (
        f"\n… and {len(ordered) - 1000} more" if len(ordered) > 1000 else "")


ENGLISH_FREQ = "etaoinshrdlcumwfgypbvkjxqz"


@tool("frequency-analysis", "abacus", "Letter frequency", "text",
      "Count how often each letter appears and compare it to English — the first step in breaking a substitution or Caesar cipher",
      text("data", "Ciphertext or text"))
def frequency_analysis(data):
    s = [c.lower() for c in required(data, "text") if c.isalpha()]
    if not s:
        raise ToolError("No letters to analyse")
    from collections import Counter
    counts = Counter(s)
    total = len(s)
    rows = [(c.upper(), n, f"{n / total * 100:.1f}%", "█" * round(n / total * 100)) for c, n in counts.most_common(10)]
    most = counts.most_common(1)[0][0]
    guess = (ord(most) - ord("e")) % 26
    note = (f"If this is a Caesar cipher, the commonest letter '{most.upper()}' likely maps to 'E', "
            f"a shift of {guess}. Try: rot shift={guess} (or 26-{guess}={(26 - guess) % 26}).")
    return table(rows, ("letter", "count", "share", "")) + "\n\n" + note


@tool("usernames", "aliases", "Username candidates", "text",
      "Turn full names into the usual username and email formats (jdoe, john.doe, doej, j.doe) for testing logins you are authorized to test",
      text("data", "Full names, one per line"), line("domain", "Email domain (optional)", ""))
def usernames(data, domain):
    out = []
    for raw in required(data, "names").splitlines():
        parts = [p for p in re.split(r"\s+", raw.strip()) if p]
        if not parts:
            continue
        first = re.sub(r"[^a-z]", "", parts[0].lower())
        last = re.sub(r"[^a-z]", "", parts[-1].lower()) if len(parts) > 1 else ""
        cand = {first}
        if last:
            cand |= {first + last, first + "." + last, first[0] + last, first[0] + "." + last, last + first,
                     last + first[0], first + "_" + last, last + "." + first, first[0] + last[0], last}
        names = sorted(c for c in cand if c)
        if domain.strip():
            d = domain.strip().lstrip("@")
            names = [f"{n}@{d}" for n in names]
        out.append(f"{raw.strip()}:\n  " + "\n  ".join(names))
    if not out:
        raise ToolError("No names given")
    return "\n\n".join(out)


def _words(s):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", s)
    return [w for w in re.split(r"[^A-Za-z0-9]+", s) if w]


@tool("case-convert", "chameleon", "Change case style", "text",
      "Convert an identifier or phrase between the naming styles — snake_case, camelCase, PascalCase, kebab-case, CONSTANT_CASE and Title Case",
      text("data", "Text or identifier"), choice("style", "Target style", "snake_case", "camelCase", "PascalCase", "kebab-case", "CONSTANT_CASE", "Title Case"))
def case_convert(data, style):
    w = _words(required(data, "text"))
    if not w:
        raise ToolError("Nothing to convert")
    lo = [x.lower() for x in w]
    if style == "snake_case":
        return "_".join(lo)
    if style == "kebab-case":
        return "-".join(lo)
    if style == "CONSTANT_CASE":
        return "_".join(x.upper() for x in w)
    if style == "camelCase":
        return lo[0] + "".join(x.capitalize() for x in lo[1:])
    if style == "PascalCase":
        return "".join(x.capitalize() for x in lo)
    return " ".join(x.capitalize() for x in lo)


@tool("whitespace", "tidy", "Clean up whitespace", "text",
      "Tidy whitespace: strip trailing spaces, collapse repeated blank lines, and convert tabs to spaces (or back)",
      text("data", "Text"), choice("tabs", "Tabs", "leave", "tabs to spaces", "spaces to tabs"),
      line("width", "Spaces per tab", "4"))
def whitespace(data, tabs, width):
    try:
        w = int(width)
    except ValueError:
        raise ToolError("Width must be a whole number") from None
    lines = [ln.rstrip() for ln in required(data, "text").replace("﻿", "").splitlines()]
    out, blank = [], 0
    for ln in lines:
        if not ln:
            blank += 1
            if blank > 1:
                continue
        else:
            blank = 0
        if tabs == "tabs to spaces":
            ln = ln.expandtabs(w)
        elif tabs == "spaces to tabs":
            ln = re.sub(r"^( {%d})+" % w, lambda m: "\t" * (len(m[0]) // w), ln)
        out.append(ln)
    return "\n".join(out).strip("\n")


@tool("strip-ansi", "launder", "Remove ANSI codes", "text",
      "Strip the ANSI escape codes (colours, cursor moves) out of captured terminal output so it is plain, readable text",
      text("data", "Text with escape codes"))
def strip_ansi(data):
    s = required(data, "text")
    cleaned = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", s)
    cleaned = re.sub(r"\x1b[\]P].*?(?:\x07|\x1b\\)", "", cleaned)
    cleaned = re.sub(r"\x1b[@-Z\\-_]", "", cleaned)
    return cleaned


@tool("reverse", "flip", "Reverse text", "text",
      "Reverse text by characters, by words or by lines",
      text("data", "Text"), choice("by", "Reverse by", "characters", "words", "lines"))
def reverse(data, by):
    s = required(data, "text")
    if by == "characters":
        return s[::-1]
    if by == "words":
        return " ".join(reversed(s.split()))
    return "\n".join(reversed(s.splitlines()))


@tool("extract-numbers", "gleaner", "Pull out numbers", "text",
      "Extract every number from a block of text — list them and show the count and total",
      text("data", "Text"))
def extract_numbers(data):
    nums = re.findall(r"-?\d[\d,]*\.?\d*", required(data, "text"))
    vals = []
    for n in nums:
        clean = n.replace(",", "")
        try:
            vals.append(float(clean) if "." in clean else int(clean))
        except ValueError:
            pass
    if not vals:
        raise ToolError("No numbers found")
    total = sum(vals)
    return f"{len(vals)} numbers (total {total:g})\n\n" + "\n".join(str(v) for v in vals)


@tool("wrap", "fold", "Wrap text", "text",
      "Reflow text to a fixed line width — for commit messages, comments or emails that need hard wrapping",
      text("data", "Text"), line("width", "Line width", "72"))
def wrap(data, width):
    try:
        w = int(width)
    except ValueError:
        raise ToolError("Width must be a whole number") from None
    if not 1 <= w <= 500:
        raise ToolError("Width must be 1 to 500")
    out = []
    for para in required(data, "text").split("\n\n"):
        out.append(textwrap.fill(" ".join(para.split()), width=w))
    return "\n\n".join(out)


@tool("sort-natural", "rungs", "Natural sort", "text",
      "Sort lines the way a human expects — item2 before item10 — by reading the numbers inside them as numbers",
      text("data", "Lines"), choice("order", "Order", "ascending", "descending"))
def sort_natural(data, order):
    lines = required(data, "text").splitlines()

    def key(s):
        return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", s)]
    out = sorted((ln for ln in lines if ln.strip()), key=key, reverse=(order == "descending"))
    return "\n".join(out)


_LOREM = ("lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor "
          "incididunt ut labore et dolore magna aliqua enim ad minim veniam quis nostrud "
          "exercitation ullamco laboris nisi aliquip ex ea commodo consequat").split()


@tool("titlecase", "capitalize", "Title case", "text",
      "Capitalize a heading properly — small words like 'of' and 'the' stay lowercase unless first or last",
      text("data", "Text"))
def titlecase(data):
    small = {"a", "an", "and", "as", "at", "but", "by", "for", "if", "in", "nor",
             "of", "on", "or", "per", "the", "to", "via", "vs"}
    words = required(data, "text").split()
    out = []
    for i, w in enumerate(words):
        low = w.lower()
        if i not in (0, len(words) - 1) and low in small:
            out.append(low)
        else:
            out.append(w[:1].upper() + w[1:].lower() if w else w)
    return " ".join(out)


@tool("lorem", "filler", "Lorem ipsum", "text",
      "Generate placeholder lorem-ipsum words for mockups",
      line("count", "Words", "30"))
def lorem(count):
    n = number(count, "count", 1, 2000)
    words = (_LOREM * (n // len(_LOREM) + 1))[:n]
    words[0] = words[0].capitalize()
    return " ".join(words) + "."


@tool("pig-latin", "oink", "Pig Latin", "text",
      "Translate English text into Pig Latin",
      text("data", "Text"))
def pig_latin(data):
    vowels = "aeiou"
    out = []
    for w in required(data, "text").split():
        m = re.match(r"^([A-Za-z]+)(.*)$", w)
        if not m:
            out.append(w)
            continue
        core, tail = m.group(1), m.group(2)
        low = core.lower()
        if low[0] in vowels:
            pig = core + "way"
        else:
            i = next((j for j, c in enumerate(low) if c in vowels), len(low))
            pig = core[i:] + core[:i] + "ay"
        out.append(pig + tail)
    return " ".join(out)


@tool("acronym", "initials", "Make an acronym", "text",
      "Build an acronym from the first letter of each significant word in a phrase",
      text("data", "Phrase", "Portable Document Format"))
def acronym(data):
    small = {"of", "the", "and", "a", "an", "for", "to", "in", "on"}
    letters = [w[0].upper() for w in re.findall(r"[A-Za-z]+", required(data, "phrase"))
               if w.lower() not in small]
    if not letters:
        raise ToolError("No words to abbreviate")
    return "".join(letters)


@tool("indent", "margin", "Indent or dedent", "text",
      "Add or remove a fixed number of leading spaces on every line",
      text("data", "Text"), choice("mode", "Mode", "add", "remove"), line("spaces", "Spaces", "4"))
def indent(data, mode, spaces):
    n = number(spaces, "spaces", 0, 80)
    if not data or not data.strip():
        raise ToolError("Missing: text")
    lines = data.splitlines()
    if mode == "add":
        return "\n".join(" " * n + ln for ln in lines)
    return "\n".join(ln[min(n, len(ln) - len(ln.lstrip(" "))):] for ln in lines)


@tool("line-numbers", "gutter", "Number lines", "text",
      "Prefix each line with its line number, right-aligned",
      text("data", "Text"), line("start", "Start at", "1"))
def line_numbers(data, start):
    s = number(start, "start", 0, 10**9)
    lines = required(data, "text").splitlines()
    width = len(str(s + len(lines) - 1))
    return "\n".join(f"{str(s + i).rjust(width)}  {ln}" for i, ln in enumerate(lines))


@tool("unique-words", "lexicon", "Distinct words", "text",
      "List the distinct words in a text, sorted, with a total count",
      text("data", "Text"))
def unique_words(data):
    words = re.findall(r"[^\W\d_]+", required(data, "text").lower(), re.UNICODE)
    uniq = sorted(set(words))
    if not uniq:
        raise ToolError("No words found")
    return f"{len(uniq)} distinct of {len(words)} total\n\n" + "\n".join(uniq)


@tool("repeat", "parrot", "Repeat text", "text",
      "Repeat a piece of text a number of times, one per line or joined",
      text("data", "Text"), line("times", "Times", "3"), choice("sep", "Separator", "newline", "none", "space"))
def repeat(data, times, sep):
    n = number(times, "times", 1, 10000)
    s = required(data, "text")
    joiner = {"newline": "\n", "none": "", "space": " "}[sep]
    return joiner.join([s] * n)


@tool("leet", "haxor", "Leetspeak", "text",
      "Convert text to and from basic leetspeak (a→4, e→3, o→0, …)",
      text("data", "Text"), choice("mode", "Mode", "encode", "decode"))
def leet(data, mode):
    m = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7", "l": "1", "g": "9"}
    s = required(data, "text")
    if mode == "encode":
        return "".join(m.get(c.lower(), c) for c in s)
    rev = {"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "9": "g"}
    return "".join(rev.get(c, c) for c in s)


@tool("truncate", "ellipsis", "Truncate text", "text",
      "Cut text to a maximum length, adding an ellipsis, without breaking the last word",
      text("data", "Text"), line("width", "Max length", "40"))
def truncate(data, width):
    n = number(width, "width", 1, 10000)
    s = " ".join(required(data, "text").split())
    if len(s) <= n:
        return s
    cut = s[:n].rsplit(" ", 1)[0] if " " in s[:n] else s[:n]
    return cut.rstrip() + "…"


@tool("trim-lines", "groom", "Tidy whitespace", "text",
      "Strip trailing whitespace from every line and collapse runs of blank lines into one",
      text("data", "Text"))
def trim_lines(data):
    lines = [ln.rstrip() for ln in required(data, "text").splitlines()]
    out, blank = [], False
    for ln in lines:
        if ln == "":
            if not blank:
                out.append(ln)
            blank = True
        else:
            out.append(ln)
            blank = False
    return "\n".join(out).strip("\n")


@tool("center-text", "marquee", "Center lines", "text",
      "Center each line within a fixed width",
      text("data", "Text"), line("width", "Width", "40"))
def center_text(data, width):
    n = number(width, "width", 1, 500)
    return "\n".join(ln.strip().center(n) for ln in required(data, "text").splitlines())


@tool("sentence-case", "period", "Sentence case", "text",
      "Lowercase the text and capitalize the first letter of each sentence",
      text("data", "Text"))
def sentence_case(data):
    s = required(data, "text").lower()
    out, cap = [], True
    for ch in s:
        if cap and ch.isalpha():
            out.append(ch.upper())
            cap = False
        else:
            out.append(ch)
        if ch in ".!?":
            cap = True
    return "".join(out)


@tool("blockquote", "penman", "Markdown quote", "text",
      "Prefix every line with '> ' to make a Markdown block quote",
      text("data", "Text"))
def blockquote(data):
    return "\n".join("> " + ln if ln else ">" for ln in required(data, "text").splitlines())


def _letters(s: str) -> Counter:
    return Counter(c for c in unicodedata.normalize("NFKD", s.lower()) if c.isalnum())


@tool("anagram", "jumble", "Anagram check", "text",
      "Tell whether two phrases are anagrams, ignoring case, spaces and accents, and show the leftover letters",
      line("a", "First phrase"), line("b", "Second phrase"))
def anagram(a, b):
    x, y = _letters(required(a, "first phrase")), _letters(required(b, "second phrase"))
    if x == y:
        return f"Anagrams: yes ({sum(x.values())} letters)"
    left = "".join(sorted((x - y).elements())) or "-"
    right = "".join(sorted((y - x).elements())) or "-"
    return f"Anagrams: no\nonly in first:  {left}\nonly in second: {right}"


@tool("palindrome", "mirrorwise", "Palindrome check", "text",
      "Check whether text reads the same backwards (letters and digits only) and find the longest palindrome inside it",
      line("data", "Text"))
def palindrome(data):
    s = "".join(c for c in unicodedata.normalize("NFKD", required(data, "text").lower()) if c.isalnum())
    if not s:
        raise ToolError("No letters or digits")
    best = s[0]
    for i in range(len(s)):
        for lo, hi in ((i, i), (i, i + 1)):
            while lo >= 0 and hi < len(s) and s[lo] == s[hi]:
                lo, hi = lo - 1, hi + 1
            if hi - lo - 1 > len(best):
                best = s[lo + 1:hi]
    return f"Palindrome: {'yes' if s == s[::-1] else 'no'}\nlongest inside: {best} ({len(best)} chars)"


@tool("text-chunks", "cleaver", "Split into chunks", "text",
      "Split text into numbered pieces that fit a length limit, breaking at word boundaries — for posts, SMS or chat limits",
      text("data", "Text"), line("limit", "Max characters per piece", "280"), choice("counter", "Counter", "i/n", "none"))
def text_chunks(data, limit, counter):
    n = number(limit, "limit", 20, 100000)
    room = n - 12 if counter == "i/n" else n
    chunks, cur = [], ""
    for w in required(data, "text").split():
        while len(w) > room:
            if cur:
                chunks.append(cur)
                cur = ""
            chunks.append(w[:room])
            w = w[room:]
        if not w:
            continue
        if cur and len(cur) + 1 + len(w) <= room:
            cur += " " + w
        else:
            if cur:
                chunks.append(cur)
            cur = w
    if cur:
        chunks.append(cur)
    if counter == "i/n":
        chunks = [f"{c} ({i}/{len(chunks)})" for i, c in enumerate(chunks, 1)]
    return "\n\n".join(chunks)


@tool("unicode-normalize", "smelter", "Unicode normalization", "text",
      "Show the NFC, NFD, NFKC and NFKD forms of text, their lengths, and whether they differ from the input",
      line("data", "Text"))
def unicode_normalize(data):
    s = required(data, "text")
    rows = []
    for form in ("NFC", "NFD", "NFKC", "NFKD"):
        v = unicodedata.normalize(form, s)
        rows.append((form, len(v), "same" if v == s else "differs", v[:60]))
    return f"input: {len(s)} code points\n\n" + table(rows, ("form", "length", "vs input", "text"))


@tool("line-filter", "winnow", "Filter lines", "text",
      "Keep or drop lines that contain a word or match a regex — grep without a terminal",
      text("data", "Text"), line("pattern", "Word or regex"),
      choice("mode", "Mode", "keep matching", "drop matching"), choice("how", "Match as", "substring", "regex", "substring, ignore case"))
def line_filter(data, pattern, mode, how):
    p = required(pattern, "pattern")
    if how == "regex":
        try:
            rx = re.compile(p)
        except re.error as e:
            raise ToolError(f"Invalid pattern: {e}") from None
        hit = lambda ln: bool(rx.search(ln))
    elif how == "substring":
        hit = lambda ln: p in ln
    else:
        hit = lambda ln: p.lower() in ln.lower()
    keep = mode == "keep matching"
    out = [ln for ln in required(data, "text").splitlines() if hit(ln) == keep]
    return "\n".join(out) if out else "No line left"


GSM7 = set("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")
GSM7_EXT = set("^{}\\[~]|€\f")


@tool("sms-length", "telegram", "SMS length", "text",
      "How many SMS segments a message needs — GSM-7 or UCS-2, and which characters forced the expensive encoding",
      text("data", "Message"))
def sms_length(data):
    s = data.strip("\n")
    if not s:
        raise ToolError("Missing: message")
    odd = sorted({c for c in s if c not in GSM7 and c not in GSM7_EXT})
    if odd:
        units, single, multi, enc = len(s.encode("utf-16-le")) // 2, 70, 67, "UCS-2"
    else:
        units, single, multi, enc = sum(2 if c in GSM7_EXT else 1 for c in s), 160, 153, "GSM-7"
    segments = 1 if units <= single else -(-units // multi)
    out = [f"encoding: {enc}", f"length:   {units} units ({len(s)} characters)", f"segments: {segments}",
           f"left in last segment: {(single if segments == 1 else multi * segments) - units}"]
    if odd:
        out.append("non-GSM characters: " + " ".join(repr(c) for c in odd[:20]))
    return "\n".join(out)


@tool("heading-numbers", "storey", "Number headings", "text",
      "Add (or renumber) 1. / 1.1. / 1.1.1. section numbers to Markdown headings, skipping code blocks",
      text("data", "Markdown"))
def heading_numbers(data):
    lines = required(data, "markdown").splitlines()
    rx = re.compile(r"^(#{1,6})\s+(?:\d+(?:\.\d+)*\.?\s+)?(.*)$")
    fence, levels = False, []
    for ln in lines:
        if ln.lstrip().startswith(("```", "~~~")):
            fence = not fence
        elif not fence and (m := rx.match(ln)):
            levels.append(len(m.group(1)))
    if not levels:
        raise ToolError("No Markdown headings found")
    base, counts, fence, out = min(levels), [0] * 6, False, []
    for ln in lines:
        if ln.lstrip().startswith(("```", "~~~")):
            fence = not fence
        elif not fence and (m := rx.match(ln)):
            lv = len(m.group(1)) - base
            counts[lv] += 1
            counts[lv + 1:] = [0] * (5 - lv)
            ln = f"{m.group(1)} {'.'.join(map(str, counts[:lv + 1]))}. {m.group(2)}"
        out.append(ln)
    return "\n".join(out)
