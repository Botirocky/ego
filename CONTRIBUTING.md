# Contributing to ego

Thanks for helping. ego is small on purpose: one tool is one function, and most contributions are a new tool or a fix to an existing one.

## Setup

You need Python 3.12+ and [uv](https://docs.astral.sh/uv/).

    git clone https://github.com/Botirocky/ego && cd ego
    uv sync
    uv run pytest
    uv run ego --no-intro

## Add a tool

1. Pick the file in `src/ego/tools/` that matches the category: `data`, `text`, `files` (category `file`), `domain`, `network`, `encoding`, `generate`, `machine`, `flipper` or `security`.
2. Write one decorated function. The decorator takes an id, a one-word codename, a name, the category, a one-line summary, and the form fields:

```python
@tool("http-status", "verdict", "HTTP status codes", "data", "What a status code means and who is to blame",
      line("code", "Status code or part of its name"))
def http_status(code):
    c = required(code, "status code")
    ...
    return table(rows, ("code", "meaning"))
```

3. Return a string. Use `table()` for aligned columns and `size()` for byte counts.
4. Bad input raises `ToolError("what is wrong and what to type instead")`. Never let a plain exception escape: the helpers `required()`, `number()`, `file()` and `directory()` do the checking for you.
5. Pass `network=True` when the tool talks to the internet.
6. Add a test to `tests/test_tools.py`: one call with good input, one with bad input that expects `ToolError`.
7. Add a row to the right table in `README.md` and raise the tool count in its first line.

Field types: `line` (one line), `text` (multi-line, also filled from stdin with `ego run`), `path` (a file with a browse button), `folder`, `choice` (a fixed list, the first is the default).

The codename must be unique: the test suite checks it.

## Write it in another language

A tool that is easier in Ruby, Rust, Go or shell can be a plugin instead: see [plugins/README.md](plugins/README.md). Example plugins are welcome in `plugins/` with a short entry in its table.

## Rules

- **Scope.** ego looks at things you own: your files, your machine, your devices, your domains, and public facts about servers and projects. Scanners go into `security`, take the permission field (`choice(*PERMISSION)`) and validate the target with `_host()` or `_url()`. No tools for tracking people, cracking passwords, brute-forcing logins, exploiting or flooding systems. Pull requests that add them are closed.
- **Outside programs.** Wrap a command-line program through `ego.external`: add it to `PROGRAMS` with its package names, then use `call(name, args)`. Prefer its JSON or XML output over scraping text.
- **Secrets stay local.** A tool that handles passwords, tokens or keys goes into `SENSITIVE` in `src/ego/app.py`, so its input and output are never written to disk.
- **No new dependency for a few lines.** The standard library, `pillow`, `pypdf`, `qrcode`, `dnspython`, `psutil`, `zxing-cpp` and `pyserial` are already there. Ask in the issue first if you need something else.
- **Linux and Windows.** CI runs the tests on both and builds `ego.exe`. Use `pathlib` and avoid shell commands where Python can do the job.
- **English** in the interface, code and commits.

## Pull requests

- One tool or one fix per pull request.
- `uv run pytest` passes.
- Say in the description what you tried by hand: the input and what came out.

Looking for something to do? See the issues labelled [good first issue](https://github.com/Botirocky/ego/labels/good%20first%20issue). Have an idea instead? Open an issue with the tool idea template.
