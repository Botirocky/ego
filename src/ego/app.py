import getpass
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import (
    Grid,
    Horizontal,
    ScrollableContainer,
    Vertical,
    VerticalScroll,
)
from textual.screen import ModalScreen, Screen
from textual.theme import Theme
from textual.widgets import (
    Button,
    DirectoryTree,
    Input,
    Label,
    ListItem,
    ListView,
    OptionList,
    Select,
    Static,
    Switch,
    TextArea,
)
from textual.widgets.option_list import Option

from . import art
from .state import OUTPUT, STATE, State, export, history, output_count, save_output
from .tool import CATEGORIES, PLUGIN_ERRORS, PLUGINS, SENSITIVE_PLUGINS, TOOLS, Tool, ToolError, cli, load, run

VERSION = "0.50.0"
NEUTRAL = dict(foreground="#e6e4e1", background="#0e0e0f", surface="#141415", panel="#1b1b1d", warning="#d6a548",
               error="#e0634f", success="#7fb98b", dark=True)
THEMES = [
    Theme(name="ego-darkroom", primary="#e0573e", secondary="#a1a1a6", accent="#e0573e", **NEUTRAL,
          variables={"ego-muted": "#6c6c72", "ego-dim": "#a1a1a6", "ego-line": "#262628", "ego-raised": "#1f1f21"}),
    Theme(name="ego-violet", primary="#9b7cf0", secondary="#a1a1a6", accent="#9b7cf0", **NEUTRAL,
          variables={"ego-muted": "#6c6c74", "ego-dim": "#a3a1ab", "ego-line": "#27262b", "ego-raised": "#1f1e23"}),
    Theme(name="ego-phosphor", primary="#62d18e", secondary="#a1a1a6", accent="#62d18e", **NEUTRAL,
          variables={"ego-muted": "#6a706c", "ego-dim": "#a0a6a2", "ego-line": "#252826", "ego-raised": "#1d201e"}),
]
THEME_NAMES = {"ego-darkroom": "darkroom", "ego-violet": "violet", "ego-phosphor": "phosphor"}
CATEGORY_NAME = dict(CATEGORIES)
CATEGORY_KEYS = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "minus", "equals_sign"]
SENSITIVE = {"bech32", "gitleaks", "pwned-password", "wifi-qr", "password", "password-strength", "passphrase", "token", "totp", "hmac", "jwt", "ini", "check-digit", "flipper-file", "flipper-signal", "wireguard", "env-compare", "curl-convert", "htpasswd", "password-reuse", "ntlm", "crack-time", "wordlist-mutate", "wpa-hash", "secret-scan", "reverse-shell", "jwt-sign", "htpasswd", "htpasswd-make", "basic-auth", "secret-split", "env-audit", "history-scan", "hash-crack", "jwt-crack", "jwt-forge", "password-policy"}


def short_path(p: Path) -> str:
    try:
        return "~/" + str(p.relative_to(Path.home()))
    except ValueError:
        return str(p)


class StatusBar(Horizontal):
    def compose(self) -> ComposeResult:
        yield Static(id="sb-left")
        yield Static(id="sb-right")

    def on_mount(self):
        self.hint("ctrl+k search")
        self.refresh_state()
        self.set_interval(20, self.refresh_state)

    def hint(self, message: str):
        self.query_one("#sb-left", Static).update(f"[$accent]●[/] ego {VERSION}   [$ego-muted]{message}[/]")

    def refresh_state(self):
        s: State = self.app.state
        name, progress, _ = s.level()
        filled = round(progress * 10)
        bar = f"[$accent]{'━' * filled}[/][$ego-muted]{'─' * (10 - filled)}[/]"
        self.query_one("#sb-right", Static).update(
            f"[$ego-muted]{getpass.getuser()}@{socket.gethostname()}[/]   [$foreground]{name}[/] {bar} [$ego-dim]{s.data['xp']} xp[/]   "
            f"[$ego-muted]{time.strftime('%H:%M')}[/]")


class Card(Static, can_focus=True):
    BINDINGS = [Binding("enter", "open", show=False), Binding("right", "step(1)", show=False), Binding("left", "step(-1)", show=False),
                Binding("down", "row(1)", show=False), Binding("up", "row(-1)", show=False), Binding("f", "favorite", show=False)]

    def __init__(self, t: Tool):
        super().__init__(classes="card")
        self.t = t

    def render(self):
        fav = " [$accent]◆[/]" if self.t.id in self.app.state.data["favorites"] else ""
        return (f"[$ego-muted]{self.t.number:02d}[/] [$accent]{self.t.codename}[/]{fav}\n[$foreground]{self.t.name}[/]\n"
                f"[$ego-muted]{self.t.summary}[/]")

    def action_favorite(self):
        on = self.app.state.toggle_favorite(self.t.id)
        self.refresh()
        self.app.notify(f"{self.t.codename} {'added to' if on else 'removed from'} favorites", timeout=1.5)

    def on_click(self):
        self.action_open()

    def on_focus(self):
        self.screen.query_one(StatusBar).hint(f"{self.t.codename} · enter open · f favorite · {self.t.summary}")

    def action_open(self):
        self.app.push_screen(ToolScreen(self.t))

    def _jump(self, d: int):
        siblings = [w for w in self.parent.children if isinstance(w, Card)]
        i = siblings.index(self)
        if 0 <= i + d < len(siblings):
            siblings[i + d].focus()
            siblings[i + d].scroll_visible()

    def action_step(self, d: int):
        self._jump(d)

    def action_row(self, d: int):
        self._jump(d * getattr(self.screen, "columns", lambda: 1)())


class Eye(Static):
    def on_mount(self):
        self.grid = art.eye()
        self.open = art.render(self.grid)
        self.update(self.open)
        self.set_interval(9.0, self.blink)

    def blink(self):
        self.update(art.closed(self.grid))
        self.set_timer(0.14, lambda: self.update(self.open))


class Home(Horizontal):
    def compose(self) -> ComposeResult:
        yield Eye(id="eye")
        with Vertical(id="home-side"):
            yield Static(art.big_wordmark(), id="big-mark")
            yield Static("A terminal workshop for looking into your own files, data, domains and network", id="tagline")
            yield Static(id="counts")
            yield Label("favorites", classes="label", id="fav-label")
            yield Vertical(id="favorites")
            yield Label("recent", classes="label")
            yield Vertical(id="recent")
            yield Static("   ".join(f"[$ego-dim on $panel] {k} [/] [$ego-muted]{m}[/]" for k, m in
                                    (("ctrl k", "search"), ("1–0", "category"), ("f", "favorite"), ("h", "history"), ("s", "settings"), ("f4", "theme"), ("q", "quit"))), id="keys")

    def on_mount(self):
        self.refresh_home()

    def refresh_home(self):
        s: State = self.app.state
        self.query_one("#counts", Static).update(
            f"[$foreground]{len(TOOLS)}[/] [$ego-muted]tools[/]   [$foreground]{s.data['runs']}[/] [$ego-muted]runs[/]   "
            f"[$foreground]{output_count()}[/] [$ego-muted]outputs[/]   "
            f"[$foreground]{len(s.data['discovered'])}/{len(TOOLS)}[/] [$ego-muted]discovered[/]")
        favs = [TOOLS[x] for x in s.data["favorites"] if x in TOOLS]
        fbox = self.query_one("#favorites", Vertical)
        fbox.remove_children()
        fbox.mount_all([Card(t) for t in favs[:4]])
        fbox.display = self.query_one("#fav-label").display = bool(favs)
        box = self.query_one("#recent", Vertical)
        box.remove_children()
        recent = [TOOLS[x] for x in s.data["recent"] if x in TOOLS]
        if not recent:
            box.mount(Static("[$ego-muted]Nothing run yet. Start with ctrl+k[/]"))
        box.mount_all([Card(t) for t in recent if t not in favs][:4])


class MainScreen(Screen):
    BINDINGS = [Binding("ctrl+k", "search", "search"), Binding("f4", "theme", "theme"), Binding("q", "app.quit", "quit"),
                Binding("h", "history", "history"), Binding("s", "settings", "settings"),
                Binding("escape", "category(0)", show=False)] + [Binding(k, f"category({i})", show=False) for i, k in enumerate(CATEGORY_KEYS[:len(CATEGORIES) + 1])]

    def compose(self) -> ComposeResult:
        with Horizontal(id="header"):
            yield Static(art.wordmark(), id="mark")
            yield Static(f"[$ego-muted]{len(TOOLS)} tools · ctrl+k[/]", id="header-info")
        with Horizontal(id="body"):
            with Vertical(id="nav"):
                yield Label("navigation", classes="label")
                entries = [("home", "")] + [(n, str(sum(1 for t in TOOLS.values() if t.category == k))) for k, n in CATEGORIES]
                yield ListView(*[ListItem(Static(f"[$ego-muted]{i + 1:02d}[/]  {n}"), Static(f"[$ego-muted]{c}[/]", classes="count"))
                                 for i, (n, c) in enumerate(entries)], id="categories")
            with Vertical(id="content"):
                yield Home(id="home")
                with VerticalScroll(id="grid-box"):
                    yield Static(id="grid-title")
                    yield Grid(id="grid")
        yield StatusBar()

    def on_mount(self):
        self.query_one("#grid-box").display = False
        self.query_one("#categories", ListView).index = 0

    def on_screen_resume(self):
        self.query_one(Home).refresh_home()
        self.query_one(StatusBar).refresh_state()

    def columns(self) -> int:
        return 3 if self.size.width >= 150 else 2 if self.size.width >= 96 else 1

    def on_resize(self):
        self.query_one("#grid", Grid).styles.grid_size_columns = self.columns()
        self.query_one("#eye").display = self.size.width >= 150

    @on(ListView.Highlighted, "#categories")
    def show_category(self, ev: ListView.Highlighted):
        i = ev.list_view.index or 0
        home, box = self.query_one("#home"), self.query_one("#grid-box")
        home.display, box.display = i == 0, i != 0
        if i == 0:
            home.refresh_home()
            return
        key, name = CATEGORIES[i - 1]
        tools = [t for t in TOOLS.values() if t.category == key]
        self.query_one("#grid-title", Static).update(
            f"[$ego-muted]{i + 1:02d} /[/] [$foreground]{name}[/]   [$ego-muted]{len(tools)} tools · arrows · enter to open[/]")
        grid = self.query_one("#grid", Grid)
        grid.remove_children()
        grid.styles.grid_size_columns = self.columns()
        grid.mount_all([Card(t) for t in tools])

    @on(ListView.Selected, "#categories")
    def enter_category(self, ev: ListView.Selected):
        if ev.list_view.index:
            self.set_timer(0.05, self.focus_first_card)

    def focus_first_card(self):
        cards = self.query("#grid Card")
        if cards:
            cards.first().focus()

    def action_category(self, i: int):
        categories = self.query_one("#categories", ListView)
        categories.index = i
        if i == 0:
            categories.focus()
        elif not categories.has_focus:
            self.set_timer(0.05, self.focus_first_card)

    def action_search(self):
        self.app.push_screen(Search(), lambda tid: tid and self.app.push_screen(ToolScreen(TOOLS[tid])))

    def action_theme(self):
        self.app.cycle_theme()

    def action_history(self):
        self.app.push_screen(HistoryScreen())

    def action_settings(self):
        self.app.push_screen(SettingsScreen())


class SettingsScreen(Screen):
    BINDINGS = [Binding("escape", "app.pop_screen", "back")]

    def compose(self) -> ComposeResult:
        d = self.app.state.data
        with Horizontal(id="header"):
            yield Static(art.wordmark() + "  [$ego-muted]› settings[/]", id="mark")
            yield Static("[$ego-muted]esc back · space toggles[/]", id="header-info")
        with VerticalScroll(id="settings"):
            for key, label, hint, on_ in (
                    ("intro", "boot animation", "code rain, the eye and the dripping wordmark on start", d["intro"]),
                    ("update_check", "update notice", "once a day, ask GitHub whether a newer release exists", d.get("update_check", True))):
                with Horizontal(classes="setting"):
                    yield Switch(on_, id=f"s-{key}")
                    yield Static(f"[$foreground]{label}[/]\n[$ego-muted]{hint}[/]", classes="setting-text")
            yield Label("theme", classes="field-label")
            yield Select([(THEME_NAMES[t.name], t.name) for t in THEMES], value=self.app.theme if self.app.theme in THEME_NAMES else THEMES[0].name,
                         allow_blank=False, id="s-theme")
            yield Label("where things are", classes="field-label")
            yield Static(f"[$ego-muted]results:[/] {short_path(OUTPUT)}\n[$ego-muted]state:[/] {short_path(STATE)}", id="s-paths")
            with Horizontal(classes="setting-buttons"):
                yield Button("open results folder", id="s-open")
                yield Button("reset progress", id="s-reset")
        yield StatusBar()

    def on_mount(self):
        self.query_one(StatusBar).hint("settings are saved right away")
        self.query_one("#s-intro", Switch).focus()

    @on(Switch.Changed)
    def toggled(self, ev: Switch.Changed):
        self.app.state.data[ev.switch.id[2:]] = ev.value
        self.app.state.save()

    @on(Select.Changed, "#s-theme")
    def themed(self, ev: Select.Changed):
        if ev.value != self.app.theme:
            self.app.theme = ev.value
            self.app.state.data["theme"] = ev.value
            self.app.state.save()

    @on(Button.Pressed, "#s-open")
    def open_folder(self):
        OUTPUT.mkdir(parents=True, exist_ok=True)
        try:
            if sys.platform == "win32":
                os.startfile(OUTPUT)
            else:
                subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(OUTPUT)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:
            self.app.notify(f"could not open it: {e}", severity="error")

    @on(Button.Pressed, "#s-reset")
    def reset(self, ev: Button.Pressed):
        if ev.button.label.plain != "press again to reset":
            ev.button.label = "press again to reset"
            return
        d = self.app.state.data
        d.update(xp=0, runs=0, discovered=[], recent=[])
        self.app.state.save()
        ev.button.label = "reset progress"
        self.query_one(StatusBar).refresh_state()
        self.app.notify("xp, level and discoveries reset; results and favorites kept", timeout=3)


class HistoryScreen(Screen):
    BINDINGS = [Binding("escape", "app.pop_screen", "back"), Binding("ctrl+y", "copy", "copy")]

    def compose(self) -> ComposeResult:
        with Horizontal(id="header"):
            yield Static(art.wordmark() + "  [$ego-muted]› history[/]", id="mark")
            yield Static("[$ego-muted]esc back · enter open · ctrl+y copy[/]", id="header-info")
        with Horizontal(id="work"):
            with Vertical(id="form"):
                yield Label("saved results", classes="label")
                yield OptionList(id="h-list")
            with Vertical(id="result-box"):
                with Horizontal(id="result-head"):
                    yield Label("result", classes="label")
                    yield Static(id="result-state")
                with ScrollableContainer(id="result"):
                    yield Static(Text("Pick a saved result on the left", style="dim"), id="out")
        yield StatusBar()

    def on_mount(self):
        self.files = history()
        ol = self.query_one("#h-list", OptionList)
        for p in self.files:
            t = TOOLS.get(p.parent.name)
            stamp = time.strftime("%m-%d %H:%M", time.localtime(p.stat().st_mtime))
            ol.add_option(Option(Text.from_markup(f"[dim]{stamp}[/]  [bold]{t.codename if t else p.parent.name}[/]  [dim]{t.name if t else ''}[/]")))
        if not self.files:
            ol.add_option(Option("Nothing saved yet", disabled=True))
        ol.focus()
        self.query_one(StatusBar).hint(f"{len(self.files)} saved results in {short_path(OUTPUT)}")

    @on(OptionList.OptionHighlighted, "#h-list")
    def show(self, ev: OptionList.OptionHighlighted):
        if ev.option_index < len(self.files):
            p = self.files[ev.option_index]
            self.text = p.read_text(errors="replace")
            self.query_one("#out", Static).update(Text(self.text))
            self.query_one("#result-state", Static).update(f"[$ego-muted]{short_path(p)}[/]")

    def action_copy(self):
        if getattr(self, "text", ""):
            self.app.copy_to_clipboard(self.text)
            self.app.notify("copied to the clipboard", timeout=1.5)


class Search(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "dismiss(None)", show=False), Binding("down", "down", show=False), Binding("up", "up", show=False)]

    def __init__(self, takes_text: bool = False):
        super().__init__()
        self.takes_text = takes_text

    def compose(self) -> ComposeResult:
        with Vertical(id="search"):
            yield Input(placeholder="send the result to… (tools with a text field)" if self.takes_text else "tool, codename or task", id="s-input")
            yield OptionList(id="s-list")

    def on_mount(self):
        self.filter("")

    @on(Input.Changed, "#s-input")
    def changed(self, ev: Input.Changed):
        self.filter(ev.value)

    def filter(self, s: str):
        words = s.lower().split()
        ol = self.query_one("#s-list", OptionList)
        ol.clear_options()
        for t in TOOLS.values():
            if self.takes_text and not any(f.kind == "text" for f in t.fields):
                continue
            hay = f"{t.id} {t.codename} {t.name} {t.summary} {CATEGORY_NAME[t.category]}".lower()
            if all(w in hay for w in words):
                ol.add_option(Option(Text.from_markup(f"[dim]{t.number:02d}[/] [bold]{t.codename}[/]  {t.name}  [dim]{CATEGORY_NAME[t.category]}[/]"), id=t.id))
        if ol.option_count:
            ol.highlighted = 0

    def action_down(self):
        self.query_one("#s-list", OptionList).action_cursor_down()

    def action_up(self):
        self.query_one("#s-list", OptionList).action_cursor_up()

    @on(Input.Submitted, "#s-input")
    def submit(self):
        ol = self.query_one("#s-list", OptionList)
        if ol.highlighted is not None:
            self.dismiss(ol.get_option_at_index(ol.highlighted).id)

    @on(OptionList.OptionSelected, "#s-list")
    def pick(self, ev: OptionList.OptionSelected):
        self.dismiss(ev.option.id)


class Browser(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "dismiss(None)", show=False)]

    def __init__(self, folders: bool, start: str):
        super().__init__()
        self.folders = folders
        p = Path(start or "~").expanduser()
        self.start = p if p.is_dir() else p.parent if p.parent.is_dir() else Path.home()
        self.chosen = self.start

    def compose(self) -> ComposeResult:
        with Vertical(id="browser"):
            yield Static(f"[$ego-muted]choose a {'folder' if self.folders else 'file'} · enter · esc to cancel[/]")
            yield DirectoryTree(self.start, id="tree")
            if self.folders:
                yield Button("use this folder", id="use")

    @on(DirectoryTree.FileSelected)
    def file_picked(self, ev: DirectoryTree.FileSelected):
        if not self.folders:
            self.dismiss(str(ev.path))

    @on(DirectoryTree.DirectorySelected)
    def folder_picked(self, ev: DirectoryTree.DirectorySelected):
        self.chosen = ev.path

    @on(Button.Pressed, "#use")
    def use(self):
        self.dismiss(str(self.chosen))


class ToolScreen(Screen):
    BINDINGS = [Binding("escape", "app.pop_screen", "back"), Binding("f5", "run", "run", priority=True),
                Binding("ctrl+r", "run", show=False, priority=True), Binding("ctrl+y", "copy", "copy", priority=True),
                Binding("ctrl+t", "send", "send to", priority=True), Binding("ctrl+s", "export", "save as", priority=True)]

    def __init__(self, t: Tool, prefill: str | None = None):
        super().__init__()
        self.t = t
        self.busy = False
        self.prefill = prefill

    def compose(self) -> ComposeResult:
        t = self.t
        last = dict(self.app.state.data["inputs"].get(t.id, {}))
        if self.prefill is not None:
            target = next((f for f in t.fields if f.kind == "text"), None)
            if target:
                last[target.name] = self.prefill
        with Horizontal(id="header"):
            yield Static(art.wordmark() + f"  [$ego-muted]› {CATEGORY_NAME[t.category]} › {t.number:02d}[/] [$accent]{t.codename}[/]", id="mark")
            yield Static("[$ego-muted]esc back · f5 run · ctrl+y copy · ctrl+t send to · ctrl+s save as[/]", id="header-info")
        with Horizontal(id="work"):
            with VerticalScroll(id="form"):
                yield Static(f"[$foreground]{t.name}[/]", id="t-name")
                yield Static(f"[$ego-muted]{t.summary}{' · uses the network' if t.network else ''}[/]", id="t-summary")
                for f in t.fields:
                    value = last.get(f.name, f.default)
                    yield Label(f.label, classes="field-label")
                    if f.kind == "text":
                        yield TextArea(value, id=f"f-{f.name}", classes="text-field", soft_wrap=True, show_line_numbers=False)
                    elif f.kind == "choice":
                        yield Select([(o, o) for o in f.choices], value=value if value in f.choices else f.default, allow_blank=False, id=f"f-{f.name}")
                    elif f.kind in ("path", "folder"):
                        with Horizontal(classes="path-row"):
                            yield Input(value, placeholder="~/…", id=f"f-{f.name}")
                            yield Button("browse", id=f"b-{f.name}", classes="browse")
                    else:
                        yield Input(value, id=f"f-{f.name}")
                yield Button("run  f5", id="run", variant="primary")
            with Vertical(id="result-box"):
                with Horizontal(id="result-head"):
                    yield Label("result", classes="label")
                    yield Static(id="result-state")
                with ScrollableContainer(id="result"):
                    yield Static(Text("Fill in the fields and run it (f5)" if t.fields else "Running…", style="dim"), id="out")
        yield StatusBar()

    def on_mount(self):
        self.query_one(StatusBar).hint(f"{self.t.codename} · {self.t.name}")
        first = next(iter(self.query("#form Input, #form TextArea, #form Select")), None)
        if first:
            first.focus()
        if not self.t.fields:
            self.action_run()

    @on(Button.Pressed, ".browse")
    def browse(self, ev: Button.Pressed):
        name = ev.button.id[2:]
        f = next(x for x in self.t.fields if x.name == name)
        box = self.query_one(f"#f-{name}", Input)
        self.app.push_screen(Browser(f.kind == "folder", box.value), lambda p: p and setattr(box, "value", p))

    @on(Button.Pressed, "#run")
    def pressed(self):
        self.action_run()

    def values(self) -> dict[str, str]:
        out = {}
        for f in self.t.fields:
            w = self.query_one(f"#f-{f.name}")
            out[f.name] = w.text if isinstance(w, TextArea) else str(w.value) if isinstance(w, Select) else w.value
        return out

    def action_run(self):
        if self.busy:
            return
        self.busy = True
        values = self.values()
        if self.t.id not in SENSITIVE:
            self.app.state.remember(self.t.id, values)
        self.query_one("#result-state", Static).update("[$accent]●[/] [$ego-muted]running…[/]")
        started = time.perf_counter()
        self.ticker = self.set_interval(1, lambda: self.query_one("#result-state", Static).update(
            f"[$accent]●[/] [$ego-muted]running… {time.perf_counter() - started:.0f} s[/]"))
        self.execute(values)

    def action_copy(self):
        if getattr(self, "last_out", ""):
            self.app.copy_to_clipboard(self.last_out)
            self.app.notify("result copied to the clipboard", timeout=1.5)
        else:
            self.app.notify("run the tool first", timeout=1.5)

    def action_send(self):
        if not getattr(self, "last_out", ""):
            self.app.notify("run the tool first", timeout=1.5)
            return
        out = self.last_out
        self.app.push_screen(Search(takes_text=True), lambda tid: tid and self.app.push_screen(ToolScreen(TOOLS[tid], prefill=out)))

    def action_export(self):
        if not getattr(self, "last_out", ""):
            self.app.notify("run the tool first", timeout=1.5)
            return
        default = Path.home() / "ego" / f"{self.t.codename}-{time.strftime('%Y%m%d-%H%M%S')}.txt"
        self.app.push_screen(SaveAs(str(default)), self.save_as)

    def save_as(self, target: str | None):
        if not target:
            return
        values = None if self.t.id in SENSITIVE else self.values()
        try:
            p = export(Path(target), self.t.id, self.t.name, self.last_out, values)
        except FileExistsError as e:
            self.app.notify(f"{e}, pick another name", severity="warning", timeout=3)
            return
        except OSError as e:
            self.app.notify(f"could not save: {e}", severity="error", timeout=4)
            return
        self.app.notify(f"saved to {short_path(p)}", timeout=3)

    @work(thread=True)
    def execute(self, values: dict[str, str]):
        t0 = time.perf_counter()
        try:
            out, err = run(self.t, values), None
        except ToolError as e:
            out, err = "", str(e)
        except Exception as e:
            out, err = "", f"Unexpected error: {type(e).__name__}: {e}"
        self.app.call_from_thread(self.done, out, err, time.perf_counter() - t0)

    def done(self, out: str, err: str | None, secs: float):
        self.busy = False
        self.ticker.stop()
        state = self.query_one("#result-state", Static)
        if err:
            self.query_one("#out", Static).update(Text(err, style=self.app.theme_variables.get("error", "red")))
            state.update(f"[$error]●[/] [$ego-muted]error · {secs:.2f} s[/]")
            return
        self.last_out = out
        path = None if self.t.id in SENSITIVE else save_output(self.t.id, out)
        before = self.app.state.level()[0]
        xp = self.app.state.ran(self.t.id)
        after = self.app.state.level()[0]
        if after != before:
            self.app.notify(f"level up: {after}", title="ego", timeout=4)
        self.query_one("#out", Static).update(Text(out))
        self.query_one("#result", ScrollableContainer).scroll_home(animate=False)
        where = short_path(path) if path else "not saved, contains secrets"
        state.update(f"[$success]●[/] [$ego-muted]done · {secs:.2f} s · +{xp} xp · {where}[/]")
        self.query_one(StatusBar).refresh_state()


class SaveAs(ModalScreen[str | None]):
    BINDINGS = [Binding("escape", "dismiss(None)", show=False)]

    def __init__(self, default: str):
        super().__init__()
        self.default = default

    def compose(self) -> ComposeResult:
        with Vertical(id="save-as"):
            yield Label("save the result as  [dim].txt plain · .md with the input · .json for scripts[/]", classes="field-label")
            yield Input(self.default, id="sa-path")
            with Horizontal(classes="setting-buttons"):
                yield Button("save", id="sa-save", variant="primary")
                yield Button("cancel", id="sa-cancel")

    def on_mount(self):
        box = self.query_one("#sa-path", Input)
        box.focus()
        box.cursor_position = len(box.value)

    @on(Input.Submitted, "#sa-path")
    @on(Button.Pressed, "#sa-save")
    def save(self):
        self.dismiss(self.query_one("#sa-path", Input).value.strip() or None)

    @on(Button.Pressed, "#sa-cancel")
    def cancel(self):
        self.dismiss(None)


class Boot(Screen):
    def compose(self) -> ComposeResult:
        yield Static(id="boot-rain")
        with Vertical(id="boot"):
            yield Static(id="boot-eye")
            yield Static(id="boot-mark")
            yield Static(id="boot-line")

    def on_mount(self):
        self.grid = art.eye()
        self.frame = 0
        self.timer = self.set_interval(1 / 24, self.step)

    def step(self):
        self.frame += 1
        f = self.frame
        density = 1.0 if f < 18 else max(0.0, 1 - (f - 18) / 26)
        w, h = self.size
        self.query_one("#boot-rain", Static).update(art.rain(w, h, f, density) if density else "")
        if f >= 10:
            revealed = max(0.0, min(1.0, (f - 16) / 22))
            self.query_one("#boot-eye", Static).update(art.render(self.grid, revealed, f))
        if f >= 40:
            self.query_one("#boot-mark", Static).update(art.drip(f - 40))
        if f == 46:
            self.query_one("#boot-line", Static).update(f"[$ego-muted]{len(TOOLS)} tools developed · look inward[/]")
        if f >= 90:
            self.finish()

    def finish(self):
        self.timer.stop()
        if self.app.screen is self:
            self.app.pop_screen()

    def on_key(self):
        self.finish()

    def on_click(self):
        self.finish()


class Ego(App):
    CSS_PATH = "ego.tcss"
    TITLE = "ego"
    ENABLE_COMMAND_PALETTE = False

    def __init__(self, intro: bool | None = None):
        super().__init__()
        load()
        SENSITIVE.update(SENSITIVE_PLUGINS)
        self.state = State()
        self.intro = self.state.data["intro"] if intro is None else intro
        for t in THEMES:
            self.register_theme(t)
        self.theme = self.state.data["theme"] if self.state.data["theme"] in THEME_NAMES else THEMES[0].name

    def get_theme_variable_defaults(self) -> dict[str, str]:
        return dict(THEMES[0].variables)

    def on_mount(self):
        self.push_screen(MainScreen())
        if self.intro:
            self.push_screen(Boot())
        if self.state.data.get("update_check", True) and time.time() - self.state.data.get("update_checked", 0) > 86400:
            self.check_update()

    @work(thread=True, exit_on_error=False)
    def check_update(self):
        latest = newer_release(VERSION)
        self.state.data["update_checked"] = time.time()
        self.call_from_thread(self.state.save)
        if latest:
            self.call_from_thread(self.notify, f"ego {latest} is out: github.com/Botirocky/ego/releases", timeout=10)

    def cycle_theme(self):
        names = [t.name for t in THEMES]
        self.theme = names[(names.index(self.theme) + 1) % len(names)] if self.theme in names else names[0]
        self.state.data["theme"] = self.theme
        self.state.save()
        self.notify(f"theme: {THEME_NAMES[self.theme]}", timeout=1.5)


def newer_release(current: str) -> str | None:
    import json
    import urllib.request

    req = urllib.request.Request("https://api.github.com/repos/Botirocky/ego/releases/latest", headers={"User-Agent": "ego"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            tag = json.loads(r.read(200_000)).get("tag_name", "")
    except (OSError, ValueError):
        return None

    def parts(v):
        return tuple(int(x) for x in re.findall(r"\d+", v)[:3])

    return tag.lstrip("v") if tag and parts(tag) > parts(current) else None


def install_cli(names: list[str]) -> int:
    from . import external

    if not names:
        rows = external.status()
        w = max(len(n) for n, _, _ in rows)
        for n, where, what in rows:
            print(f"{'✓' if where != 'missing' else '·'} {n:<{w}}  {what:<52} {where}")
        print("\nego install <name> ... or ego install --all")
        return 0
    if names == ["--all"]:
        names = [n for n, where, _ in external.status() if where == "missing"]
        if not names:
            print("everything is installed")
            return 0
    unknown = [n for n in names if n not in external.PROGRAMS]
    if unknown:
        print(f"unknown program: {', '.join(unknown)} (known: {', '.join(external.PROGRAMS)})", file=sys.stderr)
        return 2
    ok, log = external.install(names, interactive=True)
    print(log)
    return 0 if ok else 1


def main():
    args = sys.argv[1:]
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if "--sandbox" in args:
        from . import sandbox
        sys.exit(sandbox.run([a for a in args if a != "--sandbox"]))
    if args and args[0] == "run":
        code, out = cli(args[1:], sys.stdin)
        print(out, file=sys.stderr if code and "--json" not in args else sys.stdout)
        sys.exit(code)
    if args and args[0] == "install":
        sys.exit(install_cli(args[1:]))
    if "--version" in args:
        print(f"ego {VERSION}")
        return
    if "--help" in args or "-h" in args:
        print(f"ego {VERSION} · a terminal workshop for looking into your own files, data, domains and network\n\n"
              f"  ego                          start\n  ego --no-intro               skip the boot animation\n  ego --list                   list every tool\n  ego --version                print the version\n"
              f"  ego run <tool> [field=value] run one tool without the interface (text fields also read stdin)\n"
              f"  ego run <tool> --help        show the fields of a tool\n  ego run <tool> ... --json    machine-readable result\n"
              f"  ego install                  which outside programs (nmap, trivy, exiftool...) are installed\n"
              f"  ego install <name> | --all   install them with your package manager\n"
              f"  ego --sandbox [...]           run ego cut off from your home folder and the network; plugins read-only, results\n"
              f"                               and settings thrown away on exit (Linux, bubblewrap). Works with run too\n"
              f"  ego --plugins                plugins in {PLUGINS} and why any failed to load\n\n"
              f"Outputs are saved to {OUTPUT}")
        return
    if "--list" in args:
        tools = load().values()
        w = max(len(t.name) for t in tools)
        for t in tools:
            print(f"{t.number:>3}  {t.codename:<12} {t.name:<{w}}  {CATEGORY_NAME[t.category]}" + (f"  (plugin {t.plugin})" if t.plugin else ""))
        return
    if "--plugins" in args:
        plugins = [t for t in load().values() if t.plugin]
        print(f"{PLUGINS}\n")
        for t in plugins:
            print(f"ok      {t.plugin}: {t.codename} · {t.name}")
        for e in PLUGIN_ERRORS:
            print(f"failed  {e}")
        if not plugins and not PLUGIN_ERRORS:
            print("No plugins. Each one is a folder with an ego-plugin.json, see plugins/ in the ego repository")
        return
    Ego(intro=False if "--no-intro" in args else None).run()


if __name__ == "__main__":
    main()
