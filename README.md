# ego

A terminal workshop for looking into your own files, data, domains and network. 137 tools in one searchable place, each with a codename, a form and a saved result.

![ego starting up: code rain, the eye, then a QR code made from the search](docs/ego.webp)

- On start code rain falls across the screen, an eye develops out of the noise like a photo in a darkroom, and the wordmark drips into place. The eye then keeps watching from the home screen. Any key skips it
- `ctrl+k` finds any tool by name, codename or task, `1`–`9` and `0` jump between categories, arrows move between cards, `f` marks a favorite, `h` opens the history of saved results, `s` opens the settings (boot animation, update notice, theme, results folder, reset progress), `ctrl+y` copies a result, `ctrl+t` sends it into another tool, `ctrl+s` saves it as .txt, .md or .json, and each tool remembers your last input
- Once a day ego asks GitHub whether a newer release exists and says so; nothing else is sent, and it can be turned off in the settings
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
    ego --version   print the version

Run a single tool without the interface, for scripts and pipes. Pick the tool by codename, id or number; text fields read stdin when it is piped:

    ego run mask data=hello              # aGVsbG8=
    curl -s https://api.github.com | ego run align
    ego run seal domain=example.com
    ego run mask --help                  # the fields of a tool
    ego run mask data=hello --json       # {"tool": "base64", "ok": true, "result": "aGVsbG8="}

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
| 21 | `flake` | Snowflake decoder | When a Discord, X or Instagram ID was created, and what else is packed into it |
| 22 | `verdict` | HTTP status codes | What a status code means and whose fault it is, or search them by name |
| 23 | `bearing` | GPS coordinates | Decimal and degrees-minutes-seconds both ways, plus distance and direction to a second point |
| 24 | `disguise` | User-Agent parser | Browser, version, system and device behind a User-Agent string, bots included |

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 25 | `sieve` | Regex tester | Every match with its groups and position |
| 26 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 27 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 28 | `shift` | Caesar and ROT13 | Shift letters, or show all 25 shifts to crack one |
| 29 | `telegraph` | Morse code | Text to Morse and back |
| 30 | `bits` | Text to binary | Text as bits and back |
| 31 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 32 | `filler` | Lorem ipsum | Placeholder text in paragraphs |
| 33 | `order` | Sort lines | Alphabetical, natural, numeric, by length, reversed or shuffled |
| 34 | `swap` | Find and replace | Plain or regex replace with a count of changes |
| 35 | `fold` | Wrap text | Rewrap paragraphs to a width, optionally indented |
| 36 | `banner` | Block letters | Big block text like the ego logo, mirrored if you like, and safe to paste where spaces get eaten |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 37 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 38 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 39 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 40 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 41 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 42 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 43 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 44 | `raw` | Hexdump | Bytes as hex and text |
| 45 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 46 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 47 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 48 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 49 | `palette` | Image palette | Size, mode and the dominant colors of an image with their share |
| 50 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 51 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 52 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 53 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 54 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |
| 55 | `chronicle` | Git repository summary | Branch, remotes, commit count, top authors, recent commits and uncommitted work |
| 56 | `volume` | Lines of code | Files, lines, blank and comment lines per language in a folder |
| 57 | `decipher` | QR and barcode reader | Reads every QR code and barcode in an image (EAN, Code 128, Data Matrix, PDF417…) |
| 58 | `kin` | Similar images | Groups pictures that look alike even when resized, recompressed or slightly edited |
| 59 | `folio` | PDF merge | Joins several PDFs into one, in the order given |
| 60 | `sever` | PDF pages | Copies chosen pages (1-3,5,8-) into a new PDF; the original stays |
| 61 | `recast` | Image convert | New format and size in a copy, metadata removed; the original stays |
| 62 | `etch` | Image to ASCII art | A picture drawn with characters, for a README, a chat or a terminal banner |
| 63 | `vault` | SQLite inspector | Tables, row counts, columns and settings of a SQLite database, opened read-only |
| 64 | `parallax` | Compare two folders | Files only on one side and files that differ, e.g. a backup against the original |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 65 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 66 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 67 | `facade` | HTTP headers | Response headers and a security score |
| 68 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 69 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 70 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 71 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 72 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 73 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 74 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 75 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 76 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 77 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |
| 78 | `muzzle` | Defang and refang | Make URLs, IPs and emails unclickable for reports, or restore them |
| 79 | `rinse` | Tracking URL cleaner | Strips tracking parameters and unwraps Google, Facebook and Outlook redirects in a whole text |
| 80 | `postmark` | Email header analyzer | Route, delays, SPF/DKIM/DMARC results and spoofing signs from raw headers |
| 81 | `summons` | Discord invite | Public server info behind an invite: name, members online, channel, expiry |
| 82 | `arcade` | Roblox game | A game's visits, players online, favorites and dates, from a place link or ID |
| 83 | `guild` | Roblox group | A community's members, owner, entry rules and shout |
| 84 | `forge` | GitHub repository | Stars, forks, language, license, last push and latest release |
| 85 | `mailbox` | Email address check | Syntax, whether the domain takes mail, disposable or free provider, role address |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 86 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 87 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 88 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 89 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 90 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 91 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 92 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 93 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 94 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 95 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 96 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 97 | `maker` | MAC vendor | Which company made a network card, from its MAC address |
| 98 | `atlas` | IP location | Approximate country, city, time zone and network of an IP address (empty: your own) |
| 99 | `stopwatch` | HTTP timing | Where the time goes: DNS, connect, TLS, first byte and download |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 100 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 101 | `percent` | URL encoding | Percent-encode and decode |
| 102 | `hex` | Hex | Text to hex and back |
| 103 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 104 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 105 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 106 | `entities` | HTML entities | < > & " and back |
| 107 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 108 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |
| 109 | `spectrum` | Base32, Base85, Ascii85 | Encode or decode the other base encodings |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 110 | `key` | Password generator | Cryptographically strong passwords |
| 111 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 112 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 113 | `token` | Random token | For API keys, secrets, salts |
| 114 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 115 | `beacon` | Wi-Fi QR code | Guests join your network by scanning, no typing (nothing is saved to disk) |
| 116 | `time` | Timestamp | Unix time and dates both ways, empty for now |
| 117 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 118 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 119 | `dice` | Dice and random numbers | Roll dice like 3d6+2, or pick numbers in a range |
| 120 | `audit` | IBAN and card number check | Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 121 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 122 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 123 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 124 | `crowd` | Top processes | What uses your CPU and memory right now |
| 125 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 126 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 127 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 128 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 129 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |
| 130 | `keyring` | SSH key audit | Your SSH keys: type, strength, passphrase, file permissions and authorized_keys |

### flipper

| # | codename | tool | what it does |
|---|---|---|---|
| 131 | `dolphin` | Flipper status | Firmware, hardware, battery and SD card of a Flipper Zero on USB |
| 132 | `burrow` | Flipper files | Browse the Flipper's SD card: folders and files with sizes |
| 133 | `stash` | Flipper backup | Copies a Flipper folder to this computer and checks every file with MD5 |
| 134 | `hatchery` | Flipper apps | Installed apps (.fap) by category, with sizes |
| 135 | `whisper` | Flipper log | Records what the Flipper logs for a few seconds, for chasing app or radio problems |
| 136 | `parcel` | Flipper upload | Sends a file from this computer to the Flipper and verifies it with MD5 |
| 137 | `scroll` | Flipper file reader | Explains .sub, .ir, .nfc, .rfid and .ibtn files, local or on the Flipper |

### Flipper Zero

Plug the Flipper in over USB (unlocked, no app running, qFlipper closed) and the flipper tools find it on their own; the port field is only for when you have more than one. They talk to the Flipper's own command line, so any firmware works (official, Momentum, Unleashed). Backups and uploads are checked file by file with MD5. The default backup mode keeps one mirror folder and only downloads new and changed files. USB moves about 130 KB/s, so a backup over 500 MB stops with an estimate instead of running for hours: use a card reader for the whole SD card. On Linux the serial port needs your user in the `uucp` (Arch) or `dialout` (Debian, Ubuntu) group. Nothing here transmits radio, infrared or BadUSB: ego reads, backs up and explains your files.

## Scope

ego looks at things you own: your files, your machine, your devices, your domains, plus public facts about servers, games, groups and repositories. The port check and the network tools are meant for your own network. There are no tools for tracking people, cracking passwords or attacking other systems, and none will be added.

## Contributing

ego is still in development and help is welcome. A new tool is usually one function and one test: [CONTRIBUTING.md](CONTRIBUTING.md) walks through it, and the [good first issues](https://github.com/Botirocky/ego/labels/good%20first%20issue) are ready to pick up.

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
