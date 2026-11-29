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
