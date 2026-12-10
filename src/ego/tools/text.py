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


@tool("caesar", "shift", "Caesar and ROT13", "text", "Shift letters, or show all 25 shifts to crack one",
      text("data", "Text"), line("shift", "Shift (empty for all)", "13"))
def caesar(data, shift):
    def rot(s, k):
        return "".join(chr((ord(c) - b + k) % 26 + b) if c.isascii() and c.isalpha() else c
                       for c in s for b in [65 if c.isupper() else 97])

    if not shift.strip():
        return "\n".join(f"{k:2d}  {rot(data, k)[:100]}" for k in range(1, 26))
    return rot(data, number(shift, "Shift", -25, 25))


@tool("morse", "telegraph", "Morse code", "text", "Text to Morse and back", text("data", "Text or Morse"), choice("mode", "Mode", "encode", "decode"))
def morse(data, mode):
    if mode == "encode":
        return " / ".join(" ".join(MORSE.get(c, "?") for c in w) for w in data.lower().split())
    back = {v: k for k, v in MORSE.items()}
    return " ".join("".join(back.get(c, "?") for c in w.split()) for w in re.split(r"\s*/\s*|\s{3,}", data.strip()))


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


@tool("lorem", "filler", "Lorem ipsum", "text", "Placeholder text in paragraphs", line("paragraphs", "Paragraphs", "3"))
def lorem(paragraphs):
    r = random.Random()
    out = []
    for _ in range(number(paragraphs, "Paragraphs", 1, 50)):
        sentences = []
        for _ in range(r.randint(3, 6)):
            s = " ".join(r.choice(LOREM) for _ in range(r.randint(6, 14)))
            sentences.append(s.capitalize() + ".")
        out.append(" ".join(sentences))
    return "\n\n".join(out)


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


@tool("wrap", "fold", "Wrap text", "text", "Rewrap paragraphs to a width, optionally indented",
      text("data", "Text"), line("width", "Width", "72"), line("indent", "Indent (spaces)", "0"))
def wrap(data, width, indent):
    w, pad = number(width, "Width", 10, 400), " " * number(indent, "Indent", 0, 40)
    paras = re.split(r"\n\s*\n", data.strip())
    return "\n\n".join(textwrap.fill(" ".join(p.split()), w, initial_indent=pad, subsequent_indent=pad) for p in paras)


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


@tool("block-letters", "banner", "Block letters", "text", "Big block text like the ego logo, mirrored if you like, and safe to paste where spaces get eaten",
      line("text", "Text (letters, digits, . , ! ? - _ : / ')"), choice("style", "Style", "plain", "mirrored"),
      choice("spaces", "Spaces", "normal", "braille blank (for chats and comments)"))
def block_letters(text, style, spaces):
    s = required(text, "text").upper()
    if len(s) > 40:
        raise ToolError("Keep it to 40 characters or fewer")
    if missing := sorted({c for c in s if c not in BLOCK}):
        raise ToolError("No block shape for: " + " ".join(missing))
    rows = [" ".join(BLOCK[c][i] for c in s) for i in range(3)]
    if style == "mirrored":
        rows = [r[::-1] + " │ " + r for r in rows]
    rows = [r.rstrip() for r in rows]
    if spaces != "normal":
        rows = [r.replace(" ", "⠀") for r in rows]
    return "\n".join(rows)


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


@tool("nato", "callsign", "Phonetic alphabet", "text", "Spell text the NATO way (Alfa, Bravo…) for phone calls and serial numbers, and back",
      line("data", "Text or words to decode"))
def nato(data):
    s = required(data, "text")
    back = {v.lower(): k for k, v in NATO.items()} | {"alpha": "a", "juliet": "j", "xray": "x", "nine": "9"}
    words = re.split(r"[\s,]+", s.strip().lower())
    if len(words) > 1 and all(w in back for w in words if w):
        return "".join(back[w] for w in words if w)
    out = []
    for ch in s:
        if ch.isspace():
            out.append("(space)")
        else:
            name = NATO.get(ch.lower())
            out.append((name.upper() if ch.isupper() else name) if name else f"“{ch}”")
    return " ".join(out)


SLUG_MAP = str.maketrans({"ß": "ss", "æ": "ae", "Æ": "AE", "ø": "o", "Ø": "O", "đ": "d", "Đ": "D", "ł": "l", "Ł": "L", "þ": "th", "&": " and "})


@tool("slug", "nameplate", "Slug maker", "text", "Turn a title into a URL slug, file name, snake_case and kebab-case, accents removed",
      line("data", "Title"), line("max", "Max length", "60"))
def slug(data, max):
    limit = number(max, "max length", 8, 200)
    plain = unicodedata.normalize("NFKD", required(data, "title").translate(SLUG_MAP)).encode("ascii", "ignore").decode()
    words = re.findall(r"[A-Za-z0-9]+", plain)
    if not words:
        raise ToolError("Nothing left after removing symbols")

    def cut(sep, ws):
        s = sep.join(ws)
        while len(s) > limit and len(ws) > 1:
            ws = ws[:-1]
            s = sep.join(ws)
        return s[:limit]

    low = [w.lower() for w in words]
    return table([("url slug", cut("-", low)), ("snake_case", cut("_", low)), ("CamelCase", cut("", [w.capitalize() for w in low])),
                  ("file name", cut("_", words)), ("CONSTANT", cut("_", [w.upper() for w in words]))])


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


@tool("readability", "lucid", "Readability", "text", "Flesch reading ease, school grade, sentence length and the longest sentences of an English text",
      text("data", "Text"))
def readability(data):
    sentences = [s for s in re.split(r"(?<=[.!?])\s+|\n{2,}", required(data, "text").strip()) if re.search(r"[A-Za-z]", s)]
    words = re.findall(r"[A-Za-z]+(?:'[a-z]+)?", data)
    if len(words) < 5:
        raise ToolError("Too short: give at least a few sentences")
    syl = sum(_syllables(w) for w in words)
    wps, spw = len(words) / len(sentences), syl / len(words)
    ease = 206.835 - 1.015 * wps - 84.6 * spw
    grade = 0.39 * wps + 11.8 * spw - 15.59
    hard = sum(1 for w in words if _syllables(w) >= 3)
    level = next(n for lim, n in ((90, "very easy"), (70, "easy"), (60, "plain"), (50, "fairly hard"), (30, "hard"), (-999, "very hard")) if ease >= lim)
    rows = [("reading ease", f"{ease:.0f} / 100, {level}"), ("school grade", f"{max(grade, 0):.1f}"), ("sentences", len(sentences)),
            ("words", len(words)), ("words per sentence", f"{wps:.1f}"), ("long words (3+ syllables)", f"{hard} ({hard / len(words):.0%})"),
            ("reading time", f"{max(1, round(len(words) / 230))} min")]
    longest = sorted(sentences, key=lambda s: -len(s.split()))[:3]
    tips = "\n".join(f"- {len(s.split())} words: {s[:90]}{'…' if len(s) > 90 else ''}" for s in longest if len(s.split()) > 25)
    return table(rows) + ("\n\nSentences worth splitting:\n" + tips if tips else "")


CC_TYPES = ("feat", "fix", "docs", "style", "refactor", "perf", "test", "build", "ci", "chore", "revert")


@tool("commit-message", "herald", "Commit message check", "text", "Subject length, imperative mood, Conventional Commits type and scope, blank line and body width of commit messages",
      text("data", "Commit message (several: separate with a line of ---)"))
def commit_message(data):
    msgs = [m.strip("\n") for m in re.split(r"^-{3,}\s*$", required(data, "message"), flags=re.M) if m.strip()]
    rows = []
    for i, msg in enumerate(msgs[:50], 1):
        lines = msg.splitlines()
        subj = lines[0].strip()
        issues = []
        cc = re.match(r"^(\w+)(\([\w./-]+\))?(!)?: (.+)$", subj)
        text_ = cc.group(4) if cc else subj
        if cc and cc.group(1) not in CC_TYPES:
            issues.append(f"type '{cc.group(1)}' is not a Conventional Commits type")
        if len(subj) > 72:
            issues.append(f"subject {len(subj)} chars (keep under 72, ideally 50)")
        elif len(subj) > 50:
            issues.append(f"subject {len(subj)} chars (50 reads best)")
        if subj.endswith("."):
            issues.append("subject ends with a period")
        first = text_.split()[0] if text_.split() else ""
        if re.fullmatch(r"\w+(ed|ing)", first, re.I) and first.lower() not in ("embed", "feed", "need", "seed", "speed", "bring", "string"):
            issues.append(f"'{first}': write it as a command (Add, Fix), not past or -ing")
        if cc and text_[:1].isupper():
            issues.append("Conventional Commits subjects usually start lowercase")
        if re.fullmatch(r"(wip|fix|update|changes?|stuff|asdf|test|misc)\.?", text_.strip(), re.I):
            issues.append("says nothing about the change")
        if len(lines) > 1 and lines[1].strip():
            issues.append("no blank line after the subject")
        long_body = [n for n, ln in enumerate(lines[2:], 3) if len(ln) > 72 and not re.match(r"\s*(https?://|\S+:\s*\S+@)", ln)]
        if long_body:
            issues.append(f"body lines over 72 chars (line {long_body[0]})")
        if cc and cc.group(3) and not any(ln.startswith("BREAKING CHANGE") for ln in lines):
            issues.append("'!' without a BREAKING CHANGE: footer explaining it")
        rows.append((i, subj[:50], "ok" if not issues else "; ".join(issues)))
    good = sum(1 for r in rows if r[2] == "ok")
    return f"{good} of {len(rows)} messages fine\n\n" + table(rows, ("#", "subject", "verdict"))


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


@tool("number-words", "recital", "Number in words", "text", "Write a number out in English words, as an ordinal, and in cheque style",
      line("number", "Number (1234, -7, 3.25)", "1234"))
def number_spell(number):
    m = re.fullmatch(r"(-?)(\d{1,21})(?:\.(\d+))?", required(number, "number").replace(",", "").replace("_", "").replace(" ", ""))
    if not m:
        raise ToolError("Write a whole or decimal number like 1234 or 3.25")
    n = int(m.group(2))
    if n >= 10 ** 21:
        raise ToolError("Too large (up to 999 quintillion)")
    w = ("minus " if m.group(1) and (n or m.group(3)) else "") + _spell(n)
    rows = [("words", w + (" point " + " ".join(ONES[int(d)] for d in m.group(3)) if m.group(3) else ""))]
    if not m.group(3) and not m.group(1):
        rows.append(("ordinal", _ordinal(_spell(n))))
    if not m.group(1):
        cents = (m.group(3) or "0")[:2].ljust(2, "0")
        rows.append(("cheque", f"{_spell(n)} and {cents}/100".capitalize()))
    return table(rows)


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


@tool("similarity", "likeness", "String similarity", "text", "How alike two strings are: edit distance, Jaro-Winkler, shared words and character trigrams, with and without case and accents",
      line("a", "First", "Kovács Botond"), line("b", "Second", "kovacs botond"))
def similarity(a, b):
    import difflib

    x, y = required(a, "first"), required(b, "second")
    if len(x) > 5000 or len(y) > 5000:
        raise ToolError("At most 5000 characters each")

    def plain(s):
        return "".join(c for c in unicodedata.normalize("NFKD", s.casefold()) if not unicodedata.combining(c)).strip()

    def grams(s):
        s = f"  {s} "
        return {s[i:i + 3] for i in range(len(s) - 2)}

    rows = []
    for label, p, q in (("as written", x, y), ("ignoring case and accents", plain(x), plain(y))):
        d = _lev(p, q)
        wa, wb = set(re.findall(r"\w+", p)), set(re.findall(r"\w+", q))
        ga, gb = grams(p), grams(q)
        rows += [(label, ""), ("  edit distance", f"{d} change{'s' * (d != 1)} ({(1 - d / max(len(p), len(q), 1)) * 100:.0f}% same)"),
                 ("  Jaro-Winkler", f"{_jaro_winkler(p, q):.3f}"), ("  difflib ratio", f"{difflib.SequenceMatcher(None, p, q).ratio():.3f}"),
                 ("  shared words", f"{len(wa & wb)} of {len(wa | wb)}" if wa | wb else "-"),
                 ("  trigram overlap", f"{len(ga & gb) / len(ga | gb):.3f}")]
    return table(rows) + "\n\n1.000 = identical. Above ~0.9 Jaro-Winkler usually means the same name with a typo."


@tool("markdown-toc", "contents", "Markdown contents", "text", "A table of contents from the headings of a Markdown document, with GitHub-style anchor links",
      text("data", "Markdown"), choice("depth", "Deepest level", "3", "2", "4", "6"))
def markdown_toc(data, depth):
    heads, fence, seen = [], None, Counter()
    for ln in required(data, "Markdown").splitlines():
        s = ln.strip()
        if m := re.match(r"(`{3,}|~{3,})", s):
            if fence is None:
                fence = m.group(1)[0]
            elif s.startswith(fence * 3):
                fence = None
            continue
        if fence is None and (m := re.match(r"(#{1,6})\s+(.+?)\s*#*\s*$", s)) and len(m.group(1)) <= int(depth):
            heads.append((len(m.group(1)), m.group(2)))
    if not heads:
        raise ToolError("No headings found (lines that start with #)")
    top = min(h[0] for h in heads)
    out = []
    for lvl, title in heads:
        plain = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", title)
        plain = re.sub(r"[`*_~]|<[^>]+>", "", plain)
        slug = re.sub(r"[^\w\- ]", "", plain.lower()).replace(" ", "-")
        n = seen[slug]
        seen[slug] += 1
        out.append(f"{'  ' * (lvl - top)}- [{plain}](#{slug}{f'-{n}' if n else ''})")
    return "\n".join(out)


SUB_TIME = re.compile(r"(\d{1,2}):(\d{2}):(\d{2})[,.](\d{3})")


@tool("subtitles", "cue", "Subtitle timing", "text", "Shift SRT or WebVTT subtitles earlier or later, or stretch them between frame rates, and renumber the cues",
      text("data", "SRT or VTT subtitles"), line("offset", "Shift (e.g. 2.5, -800ms, +1:02.3)", "0"),
      choice("rate", "Frame rate", "keep", "23.976 → 25", "25 → 23.976", "24 → 25", "25 → 24"))
def subtitles(data, offset, rate):
    src = required(data, "subtitles")
    m = re.fullmatch(r"\s*([+-]?)(?:(\d+):)?(\d+(?:\.\d+)?)\s*(ms|s)?\s*", offset or "0")
    if not m:
        raise ToolError("Shift must look like 2.5, -800ms or +1:02.3")
    sign, mins, num, unit = m.groups()
    shift = float(num) if unit == "ms" else (int(mins or 0) * 60 + float(num)) * 1000
    shift = -shift if sign == "-" else shift
    factor = {"keep": 1, "23.976 → 25": 23.976 / 25, "25 → 23.976": 25 / 23.976, "24 → 25": 24 / 25, "25 → 24": 25 / 24}[rate]
    vtt = src.lstrip("﻿").startswith("WEBVTT")
    sep = "." if vtt else ","
    clipped = 0

    def fix(t):
        nonlocal clipped
        h, mi, s, ms = map(int, t.groups())
        v = round(((h * 60 + mi) * 60 + s) * 1000 * factor + ms * factor + shift)
        if v < 0:
            clipped += 1
            v = 0
        return f"{v // 3600000:02}:{v // 60000 % 60:02}:{v // 1000 % 60:02}{sep}{v % 1000:03}"

    n, out = 0, []
    for ln in src.replace("\r\n", "\n").split("\n"):
        if "-->" in ln:
            ln, n = SUB_TIME.sub(fix, ln), n + 1
        out.append(ln)
    if not n:
        raise ToolError("No cue timings found (00:00:01,000 --> 00:00:02,000)")
    if not vtt:
        blocks, k = [], 0
        for b in re.split(r"\n\s*\n", "\n".join(out).strip()):
            lines = b.split("\n")
            if any("-->" in x for x in lines):
                k += 1
                if lines[0].strip().isdigit():
                    lines = lines[1:]
                lines = [str(k)] + lines
            blocks.append("\n".join(lines))
        res = "\n\n".join(blocks) + "\n"
    else:
        res = "\n".join(out)
    note = f"{n} cues shifted by {shift / 1000:+.3f} s" + (f", stretched ×{factor:.5f}" if factor != 1 else "")
    if clipped:
        note += f"; {clipped} timestamps went below zero and were set to 00:00:00"
    return res + f"\n\n{note}"


TRANSLIT = {**dict(zip("абвгдезийклмнопрстуфхцчшщъыьэюяёєіїґ", ["a", "b", "v", "g", "d", "e", "z", "i", "y", "k", "l", "m", "n", "o", "p", "r", "s", "t", "u", "f",
                                                         "kh", "ts", "ch", "sh", "shch", "", "y", "", "e", "yu", "ya", "yo", "ye", "i", "yi", "g"])),
            "ж": "zh",
            **dict(zip("αβγδεζηθικλμνξοπρσςτυφχψω", ["a", "v", "g", "d", "e", "z", "i", "th", "i", "k", "l", "m", "n", "x", "o", "p", "r", "s", "s", "t",
                                                   "y", "f", "ch", "ps", "o"]))}


@tool("transliterate", "rosetta", "Transliterate", "text", "Cyrillic and Greek into Latin letters, optionally with every accent removed too",
      text("data", "Text"), choice("accents", "Accents", "keep", "remove"))
def transliterate(data, accents):
    src = required(data, "text")
    out = []
    for ch in src:
        low = ch.lower()
        base = unicodedata.normalize("NFD", low)[0] if low not in TRANSLIT else low
        if base in TRANSLIT:
            t = TRANSLIT[base]
            out.append(t.capitalize() if ch != low and t else t)
        else:
            out.append(ch)
    res = "".join(out)
    if accents == "remove":
        res = "".join(c for c in unicodedata.normalize("NFKD", res) if not unicodedata.combining(c))
    return res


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


@tool("text-template", "stencil", "Fill a template", "text", "{{name}} placeholders filled from name=value lines, with the missing and unused names listed",
      text("data", "Template with {{name}} placeholders"), text("values", "Values (name=value, one per line)"))
def text_template(data, values):
    src = required(data, "template")
    vals = {}
    for ln in values.splitlines():
        if "=" in ln and not ln.lstrip().startswith("#"):
            k, v = ln.split("=", 1)
            vals[k.strip()] = v.strip().replace("\\n", "\n")
    used, missing = set(), []

    def fill(m):
        k = m.group(1)
        if k in vals:
            used.add(k)
            return vals[k]
        missing.append(k)
        return m.group(0)

    res = re.sub(r"\{\{\s*([\w.-]+)\s*\}\}", fill, src)
    notes = []
    if missing:
        notes.append("Not filled: " + ", ".join(dict.fromkeys(missing)))
    if unused := [k for k in vals if k not in used]:
        notes.append("Unused values: " + ", ".join(unused))
    return res + ("\n\n" + "\n".join(notes) if notes else "")


@tool("acronyms", "glossary", "Acronyms", "text", "Every abbreviation in a document, how often it appears, where it is first used and whether it is ever spelled out",
      text("data", "Text"))
def acronyms(data):
    src = required(data, "text")
    found = {}
    for i, ln in enumerate(src.splitlines(), 1):
        for m in re.finditer(r"\b[A-Z][A-Z0-9&]{1,7}s?\b", ln):
            k = m.group(0).rstrip("s") if m.group(0)[-1] == "s" else m.group(0)
            if sum(c.isalpha() for c in k) >= 2:
                found.setdefault(k, [0, i])[0] += 1
    if not found:
        return "No abbreviations found"
    defs = {}
    for k in found:
        letters = "".join(c for c in k if c.isalpha())
        words = r"\s+(?:(?:of|and|the|for|to|in|on|a|&)\s+)*".join(rf"{c}[\w-]*" for c in letters)
        m = re.search(rf"\b({words})\s*\(\s*{re.escape(k)}s?\s*\)", src, re.I) or re.search(rf"\b{re.escape(k)}s?\s*\(\s*({words})\s*\)", src, re.I)
        if m:
            defs[k] = m.group(1)
    rows = [(k, n, line_no, defs.get(k, "– not spelled out")) for k, (n, line_no) in sorted(found.items(), key=lambda kv: (-kv[1][0], kv[0]))]
    missing = sum(1 for k in found if k not in defs)
    return table([("abbreviations", len(found)), ("spelled out", len(found) - missing), ("never explained", missing)]) + "\n\n" + \
        table(rows[:300], ("abbreviation", "times", "first line", "meaning"))


@tool("markdown-table", "trellis", "Markdown table", "text", "A ragged Markdown, tab-separated or pasted spreadsheet table lined up into a neat Markdown table",
      text("data", "Table (Markdown pipes or tabs)"), choice("numbers", "Numbers", "keep alignment", "align right"))
def markdown_table(data, numbers):
    lines = [ln for ln in required(data, "table").splitlines() if ln.strip()]
    rows, aligns = [], None
    for ln in lines:
        if "|" in ln:
            cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        else:
            cells = [c.strip() for c in ln.split("\t")]
        if all(re.fullmatch(r":?-{1,}:?", c) for c in cells if c) and any(cells):
            aligns = ["c" if c.startswith(":") and c.endswith(":") else "r" if c.endswith(":") else "l" if c.startswith(":") else "" for c in cells]
            continue
        rows.append(cells)
    if len(rows) < 1 or max(len(r) for r in rows) < 2:
        raise ToolError("Need at least two columns (separate cells with | or tabs)")
    width = max(len(r) for r in rows)
    rows = [r + [""] * (width - len(r)) for r in rows]
    aligns = (aligns or []) + [""] * width
    if numbers == "align right":
        for i in range(width):
            body = [r[i] for r in rows[1:] if r[i]]
            if body and all(re.fullmatch(r"[-+]?[\d\s.,]+%?", c) for c in body):
                aligns[i] = "r"
    w = [max(3, *(len(r[i]) for r in rows)) for i in range(width)]

    def cell(s, i):
        return s.rjust(w[i]) if aligns[i] == "r" else s.center(w[i]) if aligns[i] == "c" else s.ljust(w[i])

    sep = [(":" if aligns[i] in "lc" and aligns[i] else "-") + "-" * (w[i] - 2) + (":" if aligns[i] in "rc" and aligns[i] else "-") for i in range(width)]
    out = ["| " + " | ".join(cell(c, i) for i, c in enumerate(rows[0])) + " |", "| " + " | ".join(sep) + " |"]
    out += ["| " + " | ".join(cell(c, i) for i, c in enumerate(r)) + " |" for r in rows[1:]]
    return "\n".join(out)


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


@tool("text-columns", "masonry", "Text columns", "text", "Lines a CSV, TSV or space-separated text up into neat columns, numbers right-aligned",
      text("data", "Text"), choice("sep", "Separator", "auto", ",", ";", "tab", "|", "spaces"), choice("numbers", "Numbers", "right-aligned", "as text"))
def text_columns(data, sep, numbers):
    rows = _split_rows(required(data, "text"), sep)
    width = max(len(r) for r in rows)
    rows = [r + [""] * (width - len(r)) for r in rows]
    widths = [max(len(r[i]) for r in rows) for i in range(width)]
    num = re.compile(r"^[-+]?[\d\s.,]*\d[%]?$")
    right = [numbers == "right-aligned" and all(num.match(r[i]) or not r[i] for r in rows[1:]) and any(r[i] for r in rows[1:]) for i in range(width)]
    out = ["  ".join((c.rjust if right[i] else c.ljust)(widths[i]) for i, c in enumerate(r)).rstrip() for r in rows]
    return "\n".join(out) + f"\n\n{len(rows)} rows, {width} columns"
