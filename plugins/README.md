# ego plugins

A plugin adds a tool to ego in any language. It is a folder in `~/ego/plugins/` (or the folder in `EGO_PLUGINS`) with an `ego-plugin.json` and a program:

```json
{
  "id": "yaml-json",
  "codename": "molt",
  "name": "YAML to JSON",
  "category": "data",
  "summary": "One line that says what it does",
  "run": ["ruby", "yaml_json.rb"],
  "fields": [
    {"name": "data", "label": "YAML or JSON", "kind": "text"},
    {"name": "direction", "label": "Direction", "kind": "choice", "choices": ["yaml to json", "json to yaml"]}
  ],
  "network": false,
  "sensitive": false,
  "timeout": 120
}
```

- `run` starts in the plugin folder. A first word that names a file in that folder is run from there.
- The program gets the form values twice: as a JSON object on stdin, and as environment variables `EGO_<FIELD>` (`EGO_DATA`, `EGO_DIRECTION`). Use whichever is easier in your language.
- What it prints on stdout is the result. To report bad input, print a message to stderr and exit with a non-zero code: ego shows the last line.
- `category` is one of ego's categories: data, text, file, domain, network, encoding, generate, machine, flipper, security. Field kinds: line, text, path, folder, choice.
- `sensitive: true` keeps the input and output off disk, like the built-in password tools.
- The id and codename must not clash with a built-in tool; a plugin that clashes is skipped.

`ego --plugins` lists what loaded and why anything failed. Plugins run with your user's rights, like any program you start: only install ones you have read, and try unknown ones with `ego --sandbox` first (empty home folder, no network, nothing kept).

## Examples here

| folder | language | codename | what it does |
|---|---|---|---|
| `yaml-json` | Ruby | `molt` | YAML to JSON and back, with Ruby's safe loader (no object tags) |
| `sparkline` | Rust | `spark` | Numbers as a one-line chart with min, max, mean and median |
| `command-shadows` | POSIX sh | `shadows` | Every copy of a command on PATH and which one wins (Linux, macOS) |

Install one:

    cp -r plugins/yaml-json ~/ego/plugins/
    cp -r plugins/sparkline ~/ego/plugins/ && (cd ~/ego/plugins/sparkline && cargo build --release)
