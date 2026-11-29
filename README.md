# ego

A terminal workshop for looking into your own files, data, domains and network. 106 tools in one searchable place, each with a codename, a form and a saved result.

```
 █▀▀█ ▀▀▀█ ▀▀▀█│ █▀▀▀ █▀▀▀ █▀▀█
 █  █ █▀ █  ▀▀█│ █▀▀  █ ▀█ █  █
 ▀▀▀▀ ▀▀▀▀ ▀▀▀▀│ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀
```

- On start code rain falls across the screen, an eye develops out of the noise like a photo in a darkroom, and the wordmark drips into place. The eye then keeps watching from the home screen. Any key skips it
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

Run a single tool without the interface, for scripts and pipes. Pick the tool by codename, id or number; text fields read stdin when it is piped:

    ego run mask data=hello              # aGVsbG8=
    curl -s https://api.github.com | ego run align
    ego run seal domain=example.com
    ego run mask --help                  # the fields of a tool

Exit code 0 on success, 1 when the tool reports an error, 2 for a wrong tool or argument. Nothing is saved to `~/ego/output/` in this mode.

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
| 17 | `permit` | Permission calculator | Octal and rwx permissions both ways, with what each class may do |
| 18 | `scale` | Size converter | A size in every unit, decimal (kB) and binary (KiB) |
| 19 | `span` | Date difference | Days, weeks and weekdays between two dates |
| 20 | `dossier` | INI and .env viewer | Sections and keys of an INI or .env file, values masked when they look secret |

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 21 | `sieve` | Regex tester | Every match with its groups and position |
| 22 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 23 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 24 | `shift` | Caesar and ROT13 | Shift letters, or show all 25 shifts to crack one |
| 25 | `telegraph` | Morse code | Text to Morse and back |
| 26 | `bits` | Text to binary | Text as bits and back |
| 27 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 28 | `filler` | Lorem ipsum | Placeholder text in paragraphs |
| 29 | `order` | Sort lines | Alphabetical, natural, numeric, by length, reversed or shuffled |
| 30 | `swap` | Find and replace | Plain or regex replace with a count of changes |
| 31 | `fold` | Wrap text | Rewrap paragraphs to a width, optionally indented |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 32 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 33 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 34 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 35 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 36 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 37 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 38 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 39 | `raw` | Hexdump | Bytes as hex and text |
| 40 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 41 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 42 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 43 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 44 | `palette` | Image palette | Size, mode and the dominant colors of an image with their share |
| 45 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 46 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 47 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 48 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 49 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |
| 50 | `chronicle` | Git repository summary | Branch, remotes, commit count, top authors, recent commits and uncommitted work |
| 51 | `volume` | Lines of code | Files, lines, blank and comment lines per language in a folder |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 52 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 53 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 54 | `facade` | HTTP headers | Response headers and a security score |
| 55 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 56 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 57 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 58 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 59 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 60 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 61 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 62 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 63 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 64 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 65 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 66 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 67 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 68 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 69 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 70 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 71 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 72 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 73 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 74 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 75 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 76 | `maker` | MAC vendor | Which company made a network card, from its MAC address |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 77 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 78 | `percent` | URL encoding | Percent-encode and decode |
| 79 | `hex` | Hex | Text to hex and back |
| 80 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 81 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 82 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 83 | `entities` | HTML entities | < > & " and back |
| 84 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 85 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |
| 86 | `spectrum` | Base32, Base85, Ascii85 | Encode or decode the other base encodings |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 87 | `key` | Password generator | Cryptographically strong passwords |
| 88 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 89 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 90 | `token` | Random token | For API keys, secrets, salts |
| 91 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 92 | `time` | Timestamp | Unix time and dates both ways, empty for now |
| 93 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 94 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 95 | `dice` | Dice and random numbers | Roll dice like 3d6+2, or pick numbers in a range |
| 96 | `audit` | IBAN and card number check | Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 97 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 98 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 99 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 100 | `crowd` | Top processes | What uses your CPU and memory right now |
| 101 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 102 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 103 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 104 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 105 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |
| 106 | `keyring` | SSH key audit | Your SSH keys: type, strength, passphrase, file permissions and authorized_keys |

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
