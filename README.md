# ego

A terminal workshop for looking into your own files, data, domains and network. 94 tools in one searchable place, each with a codename, a form and a saved result.

```
 █▀▀█ ▀▀▀█ ▀▀▀█│ █▀▀▀ █▀▀▀ █▀▀█
 █  █ █▀ █  ▀▀█│ █▀▀  █ ▀█ █  █
 ▀▀▀▀ ▀▀▀▀ ▀▀▀▀│ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀
```

- On start an eye develops out of noise, like a photo in a darkroom, then it keeps watching from the home screen
- `ctrl+k` finds any tool by name, codename or task, `1`–`9` jump between categories, arrows move between cards, `f` marks a favorite, `h` opens the history of saved results, `ctrl+y` copies a result, and each tool remembers your last input
- Every successful run is saved to `~/ego/output/<tool>/`, so nothing you found gets lost. Tools that handle secrets (passwords, tokens, TOTP, HMAC, JWT) never write their input or output to disk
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
| 12 | `radix` | Number bases | Decimal, hex, binary, octal and back, prefixes understood |
| 13 | `pigment` | Color converter | HEX, RGB, HSL and WCAG contrast against white and black |
| 14 | `clockwork` | Cron explainer | The next run times of a cron expression |
| 15 | `outline` | JSON structure | The shape and types of a JSON document at a glance |
| 16 | `markdown` | CSV → Markdown table | Paste-ready table for a README or a note |

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 17 | `sieve` | Regex tester | Every match with its groups and position |
| 18 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 19 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 20 | `shift` | Caesar and ROT13 | Shift letters, or show all 25 shifts to crack one |
| 21 | `telegraph` | Morse code | Text to Morse and back |
| 22 | `bits` | Text to binary | Text as bits and back |
| 23 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 24 | `filler` | Lorem ipsum | Placeholder text in paragraphs |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 25 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 26 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 27 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 28 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 29 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 30 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 31 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 32 | `raw` | Hexdump | Bytes as hex and text |
| 33 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 34 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 35 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 36 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 37 | `palette` | Image palette | Size, mode and the dominant colors of an image with their share |
| 38 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 39 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 40 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 41 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 42 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 43 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 44 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 45 | `facade` | HTTP headers | Response headers and a security score |
| 46 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 47 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 48 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 49 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 50 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 51 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 52 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 53 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 54 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 55 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 56 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 57 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 58 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 59 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 60 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 61 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 62 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 63 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 64 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 65 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 66 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 67 | `maker` | MAC vendor | Which company made a network card, from its MAC address |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 68 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 69 | `percent` | URL encoding | Percent-encode and decode |
| 70 | `hex` | Hex | Text to hex and back |
| 71 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 72 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 73 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 74 | `entities` | HTML entities | < > & " and back |
| 75 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 76 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 77 | `key` | Password generator | Cryptographically strong passwords |
| 78 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 79 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 80 | `token` | Random token | For API keys, secrets, salts |
| 81 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 82 | `time` | Timestamp | Unix time and dates both ways, empty for now |
| 83 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 84 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 85 | `dice` | Dice and random numbers | Roll dice like 3d6+2, or pick numbers in a range |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 86 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 87 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 88 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 89 | `crowd` | Top processes | What uses your CPU and memory right now |
| 90 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 91 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 92 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 93 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 94 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |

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
