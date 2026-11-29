# ego

A terminal workshop for looking into your own files, data, domains and network. 124 tools in one searchable place, each with a codename, a form and a saved result.

```
 █▀▀█ ▀▀▀█ ▀▀▀█│ █▀▀▀ █▀▀▀ █▀▀█
 █  █ █▀ █  ▀▀█│ █▀▀  █ ▀█ █  █
 ▀▀▀▀ ▀▀▀▀ ▀▀▀▀│ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀
```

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

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 22 | `sieve` | Regex tester | Every match with its groups and position |
| 23 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 24 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 25 | `shift` | Caesar and ROT13 | Shift letters, or show all 25 shifts to crack one |
| 26 | `telegraph` | Morse code | Text to Morse and back |
| 27 | `bits` | Text to binary | Text as bits and back |
| 28 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 29 | `filler` | Lorem ipsum | Placeholder text in paragraphs |
| 30 | `order` | Sort lines | Alphabetical, natural, numeric, by length, reversed or shuffled |
| 31 | `swap` | Find and replace | Plain or regex replace with a count of changes |
| 32 | `fold` | Wrap text | Rewrap paragraphs to a width, optionally indented |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 33 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 34 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 35 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 36 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 37 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 38 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 39 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 40 | `raw` | Hexdump | Bytes as hex and text |
| 41 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 42 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 43 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 44 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 45 | `palette` | Image palette | Size, mode and the dominant colors of an image with their share |
| 46 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 47 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 48 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 49 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 50 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |
| 51 | `chronicle` | Git repository summary | Branch, remotes, commit count, top authors, recent commits and uncommitted work |
| 52 | `volume` | Lines of code | Files, lines, blank and comment lines per language in a folder |
| 53 | `decipher` | QR and barcode reader | Reads every QR code and barcode in an image (EAN, Code 128, Data Matrix, PDF417…) |
| 54 | `kin` | Similar images | Groups pictures that look alike even when resized, recompressed or slightly edited |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 55 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 56 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 57 | `facade` | HTTP headers | Response headers and a security score |
| 58 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 59 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 60 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 61 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 62 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 63 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 64 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 65 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 66 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 67 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |
| 68 | `muzzle` | Defang and refang | Make URLs, IPs and emails unclickable for reports, or restore them |
| 69 | `rinse` | Tracking URL cleaner | Strips tracking parameters and unwraps Google, Facebook and Outlook redirects in a whole text |
| 70 | `postmark` | Email header analyzer | Route, delays, SPF/DKIM/DMARC results and spoofing signs from raw headers |
| 71 | `summons` | Discord invite | Public server info behind an invite: name, members online, channel, expiry |
| 72 | `arcade` | Roblox game | A game's visits, players online, favorites and dates, from a place link or ID |
| 73 | `guild` | Roblox group | A community's members, owner, entry rules and shout |
| 74 | `forge` | GitHub repository | Stars, forks, language, license, last push and latest release |
| 75 | `mailbox` | Email address check | Syntax, whether the domain takes mail, disposable or free provider, role address |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 76 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 77 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 78 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 79 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 80 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 81 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 82 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 83 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 84 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 85 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 86 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 87 | `maker` | MAC vendor | Which company made a network card, from its MAC address |
| 88 | `atlas` | IP location | Approximate country, city, time zone and network of an IP address (empty: your own) |
| 89 | `stopwatch` | HTTP timing | Where the time goes: DNS, connect, TLS, first byte and download |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 90 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 91 | `percent` | URL encoding | Percent-encode and decode |
| 92 | `hex` | Hex | Text to hex and back |
| 93 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 94 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 95 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 96 | `entities` | HTML entities | < > & " and back |
| 97 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 98 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |
| 99 | `spectrum` | Base32, Base85, Ascii85 | Encode or decode the other base encodings |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 100 | `key` | Password generator | Cryptographically strong passwords |
| 101 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 102 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 103 | `token` | Random token | For API keys, secrets, salts |
| 104 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 105 | `time` | Timestamp | Unix time and dates both ways, empty for now |
| 106 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 107 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 108 | `dice` | Dice and random numbers | Roll dice like 3d6+2, or pick numbers in a range |
| 109 | `audit` | IBAN and card number check | Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 110 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 111 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 112 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 113 | `crowd` | Top processes | What uses your CPU and memory right now |
| 114 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 115 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 116 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 117 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 118 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |
| 119 | `keyring` | SSH key audit | Your SSH keys: type, strength, passphrase, file permissions and authorized_keys |

### flipper

| # | codename | tool | what it does |
|---|---|---|---|
| 120 | `dolphin` | Flipper status | Firmware, hardware, battery and SD card of a Flipper Zero on USB |
| 121 | `burrow` | Flipper files | Browse the Flipper's SD card: folders and files with sizes |
| 122 | `stash` | Flipper backup | Copies a Flipper folder to this computer and checks every file with MD5 |
| 123 | `parcel` | Flipper upload | Sends a file from this computer to the Flipper and verifies it with MD5 |
| 124 | `scroll` | Flipper file reader | Explains .sub, .ir, .nfc, .rfid and .ibtn files, local or on the Flipper |

### Flipper Zero

Plug the Flipper in over USB (unlocked, no app running, qFlipper closed) and the flipper tools find it on their own; the port field is only for when you have more than one. They talk to the Flipper's own command line, so any firmware works (official, Momentum, Unleashed). Backups and uploads are checked file by file with MD5. On Linux the serial port needs your user in the `uucp` (Arch) or `dialout` (Debian, Ubuntu) group. Nothing here transmits radio, infrared or BadUSB: ego reads, backs up and explains your files.

## Scope

ego looks at things you own: your files, your machine, your devices, your domains, plus public facts about servers, games, groups and repositories. The port check and the network tools are meant for your own network. There are no tools for tracking people, cracking passwords or attacking other systems, and none will be added.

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
