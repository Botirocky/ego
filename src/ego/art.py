import math
import random

RAMP = " .·:-=+*#%@"
NOISE = "01ɘ·:.╱╲│-=+*░▒"
STYLE = {"lash": "$ego-muted", "lid": "$ego-dim", "white": "$ego-muted", "iris": "$accent", "pupil": "$foreground", "glint": "$foreground"}


def eye(w: int = 66, h: int = 21) -> list[list[tuple[str, str]]]:
    cx, cy = (w - 1) / 2, (h - 1) / 2
    ri = h * 0.62
    grid = []
    for y in range(h):
        row = []
        for x in range(w):
            u, v = (x - cx) / (w / 2), (y - cy) / (h / 2)
            edge = (1 - u * u) * 0.92
            dx, dy = x - cx, (y - cy) * 2.05
            d = math.hypot(dx, dy)
            angle = math.atan2(dy, dx)
            if abs(v) > edge + 0.12:
                if v < 0 and abs(u) < 0.86 and x % 4 == 1 and -(edge + 0.5) < v < -(edge + 0.14):
                    row.append(("╱" if u < -0.25 else "╲" if u > 0.25 else "│", "lash"))
                else:
                    row.append((" ", ""))
            elif abs(v) > edge - 0.06:
                row.append(("─" if abs(u) < 0.75 else "·", "lid"))
            elif d < ri * 0.34:
                row.append(("°", "glint") if -6.5 < dx < -2.5 and -4.6 < dy < -1.2 else ("█", "pupil"))
            elif d < ri:
                streak = 0.5 + 0.5 * math.sin(angle * 23 + math.sin(angle * 7) * 1.7)
                depth = 1 - (d - ri * 0.34) / (ri * 0.66)
                value = 0.25 + 0.55 * streak * (0.4 + 0.6 * depth) + (0.2 if d > ri * 0.9 else 0)
                row.append((RAMP[min(len(RAMP) - 1, int(value * (len(RAMP) - 1)))], "iris"))
            else:
                shade = 0.08 + 0.22 * (abs(v) / max(edge, 0.01)) + 0.12 * abs(u)
                row.append((RAMP[int(shade * 4)], "white"))
        grid.append(row)
    return grid


def render(grid, revealed: float = 1.0, frame: int = 0, seed: int = 7) -> str:
    r = random.Random(seed)
    thresholds = [[r.random() for _ in row] for row in grid]
    lines = []
    for y, row in enumerate(grid):
        parts, cur, buf = [], None, ""
        for x, (c, s) in enumerate(row):
            if thresholds[y][x] > revealed:
                if c == " " and r.random() > 0.08 + 0.25 * (1 - revealed):
                    c2, s2 = " ", ""
                else:
                    c2 = NOISE[(x * 7 + y * 13 + frame * 3) % len(NOISE)]
                    s2 = "$ego-muted" if (y + frame + x // 3) % 5 else "$ego-dim"
            else:
                c2, s2 = c, STYLE.get(s, "")
            if s2 != cur:
                if buf:
                    parts.append(f"[{cur}]{buf}[/]" if cur else buf)
                cur, buf = s2, ""
            buf += c2
        if buf:
            parts.append(f"[{cur}]{buf}[/]" if cur else buf)
        lines.append("".join(parts))
    return "\n".join(lines)


def closed(grid) -> str:
    h, w = len(grid), len(grid[0])
    return "\n".join(f"[$ego-dim]{'─' * w}[/]" if y == h // 2 else "" for y in range(h))


def wordmark() -> str:
    return "[$ego-muted]ogɘ[/][$accent]│[/][$foreground]ego[/]"


LETTERS = {"e": ["█▀▀▀", "█▀▀ ", "▀▀▀▀"], "g": ["█▀▀▀", "█ ▀█", "▀▀▀▀"], "o": ["█▀▀█", "█  █", "▀▀▀▀"]}


def big_wordmark() -> str:
    mirrored = [" " + " ".join(LETTERS[c][i][::-1] for c in "oge") for i in range(3)]
    right = [" ".join(LETTERS[c][i] for c in "ego") + " " for i in range(3)]
    return "\n".join(f"[$ego-muted]{mirrored[i]}[/][$accent]│[/] [$foreground]{right[i]}[/]" for i in range(3))


RAIN = "01ɘ:.=*+<>|╱╲ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉ"


def rain(w: int, h: int, frame: int, density: float = 1.0, seed: int = 3) -> str:
    r = random.Random(seed)
    cols = []
    for x in range(w):
        on = x % 2 == 0 and r.random() < 0.85
        cols.append((on, 0.45 + r.random() * 0.9, r.random() * h * 2, 5 + int(r.random() * h * 0.6), r.random()))
    lines = []
    for y in range(h):
        parts, cur, buf = [], None, ""
        for x in range(w):
            on, speed, offset, length, gate = cols[x]
            dist = (frame * speed + offset) % (h + length * 2) - y
            if on and gate < density and 0 <= dist < length:
                c = RAIN[(x * 31 + y * 17 + int(frame * speed) // 3 * 7) % len(RAIN)]
                s = "$foreground" if dist < 1 else "$accent" if dist < 3 else "$ego-dim" if dist < length * 0.5 else "$ego-muted"
            else:
                c, s = " ", ""
            if s != cur:
                if buf:
                    parts.append(f"[{cur}]{buf}[/]" if cur else buf)
                cur, buf = s, ""
            buf += c
        if buf:
            parts.append(f"[{cur}]{buf}[/]" if cur else buf)
        lines.append("".join(parts))
    return "\n".join(lines)


def drip(frame: int, rows: int = 4, seed: int = 11) -> str:
    r = random.Random(seed)
    top = big_wordmark()
    plain = [" " + " ".join(LETTERS[c][2][::-1] for c in "oge") + "│ " + " ".join(LETTERS[c][2] for c in "ego") + " "]
    split = plain[0].index("│")
    drops = [(x, r.randint(0, 14), r.randint(1, rows)) for x, c in enumerate(plain[0]) if c == "▀" and r.random() < 0.32]
    grid = [[" "] * len(plain[0]) for _ in range(rows + 1)]
    for x, delay, depth in drops:
        n = max(0, min(depth, (frame - delay) // 3))
        for y in range(n):
            grid[y][x] = "┃"
        if n:
            grid[n][x] = "▾" if n < depth else "•"
    out = []
    for row in grid:
        left, right = "".join(row[:split]), "".join(row[split + 1:])
        out.append(f"[$ego-muted]{left}[/] [$accent]{right}[/]".rstrip())
    return top + "\n" + "\n".join(out)
