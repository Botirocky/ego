# ego

A terminal workshop for looking into your own files, data, domains and network. 54 tools in one searchable place, each with a codename, a form and a saved result.

```
 █▀▀█ ▀▀▀█ ▀▀▀█│ █▀▀▀ █▀▀▀ █▀▀█
 █  █ █▀ █  ▀▀█│ █▀▀  █ ▀█ █  █
 ▀▀▀▀ ▀▀▀▀ ▀▀▀▀│ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀
```

- On start an eye develops out of noise, like a photo in a darkroom, then it keeps watching from the home screen
- `ctrl+k` finds any tool by name, codename or task, `1`–`8` jump between categories, arrows move between cards
- Every successful run is saved to `~/ego/output/<tool>/`, so nothing you found gets lost
- Runs earn xp and levels, from intern to mirror; tools you have never tried give more
- Three themes on `f4`: darkroom, violet, phosphor
- Linux and Windows

## Install

Linux, with [uv](https://docs.astral.sh/uv/):

    git clone https://github.com/Botirocky/ego && cd ego && ./install.sh

This installs the `ego` command and an app menu entry that opens ego in kitty with a larger font (`EGO_FONT_SIZE=16 ./install.sh` for bigger). Remove it with `./install.sh --uninstall`.

Windows: download `ego.exe` from [Releases](https://github.com/Botirocky/ego/releases) and run it. In Windows Terminal, `ctrl` + `+` makes the text larger.

From source anywhere: `uv run ego`.

    ego             start
    ego --no-intro  skip the boot animation
    ego --list      list every tool

## Tools

### data

| # | codename | tool | what it does |
|---|---|---|---|
| 01 | `align` | JSON format | Indented, readable JSON |
| 02 | `compress` | JSON minify | One line, no whitespace |
| 03 | `pointer` | JSON Pointer | Pick one value by path (RFC 6901) |
| 04 | `twin` | JSON diff | What changed between two JSON documents, by path |
| 05 | `ledger` | JSON → CSV | A list of objects as a table |
| 06 | `frame` | CSV → JSON | A table as a list of objects, delimiter detected |
| 07 | `tally` | CSV statistics | Per column: count, empty, unique, and min/max/mean/median for numbers |
| 08 | `transcribe` | TOML → JSON | A TOML config as JSON |
| 09 | `branch` | XML format | Indented, readable XML |
| 10 | `contrast` | Text diff | Line by line, as a unified diff |
| 11 | `once` | Duplicate lines | Every line once, in the original order |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 12 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 13 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 14 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 15 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 16 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 17 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 18 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 19 | `raw` | Hexdump | Bytes as hex and text |
| 20 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 21 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 22 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 23 | `match` | Compare two files | Are they identical, and if not, where they first differ |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 24 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 25 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 26 | `facade` | HTTP headers | Response headers and a security score |
| 27 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 28 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 29 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 30 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 31 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 32 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 33 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 34 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 35 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 36 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 37 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 38 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 39 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 40 | `percent` | URL encoding | Percent-encode and decode |
| 41 | `hex` | Hex | Text to hex and back |
| 42 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 43 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 44 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 45 | `entities` | HTML entities | < > & " and back |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 46 | `key` | Password generator | Cryptographically strong passwords |
| 47 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 48 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 49 | `token` | Random token | For API keys, secrets, salts |
| 50 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 51 | `time` | Timestamp | Unix time and dates both ways, empty for now |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 52 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 53 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 54 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |

## Scope

ego looks at things you own: your files, your machine, your devices, your domains. The port check and the network tools are meant for your own network. There are no tools for tracking people, cracking passwords or attacking other systems, and none will be added.

## Development

    uv sync
    uv run pytest
    uv run ego

A tool is one decorated function in `src/ego/tools/`:

```python
@tool("text-hash", "fingerprint", "Text hash", "encoding", "MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once", text("data", "Text"))
def text_hash(data):
    ...
```

The form, the search entry, the card and the saved output come from that one line.

## License

MIT
