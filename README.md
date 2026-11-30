# ego

A terminal workshop for looking into your own files, data, domains, network and security. 213 tools in one searchable place, each with a codename, a form and a saved result.

![ego starting up: code rain, the eye, then a QR code made from the search](docs/ego.webp)

- On start code rain falls across the screen, an eye develops out of the noise like a photo in a darkroom, and the wordmark drips into place. The eye then keeps watching from the home screen. Any key skips it
- `ctrl+k` finds any tool by name, codename or task, `1`–`9`, `0` and `-` jump between categories, arrows move between cards, `f` marks a favorite, `h` opens the history of saved results, `s` opens the settings (boot animation, update notice, theme, results folder, reset progress), `ctrl+y` copies a result, `ctrl+t` sends it into another tool, `ctrl+s` saves it as .txt, .md or .json, and each tool remembers your last input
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

### Outside programs

The security tools and a few file tools drive programs you may already have: nmap, testssl.sh, sslscan, ssh-audit, nuclei, nikto, ffuf, whatweb, wafw00f, trivy, gitleaks, Lynis, YARA, checksec, smbclient, snmpwalk, aapt, APKiD, apkleaks, ClamAV, WPScan, exiftool, ffmpeg, ffprobe, tesseract, binwalk, openssl, gpg, 7-Zip and tshark. ego reads their machine output (XML, JSON) and turns it into one table. A missing program is never a crash: the tool says what to install.

    ego install              # which programs are there, which are missing
    ego install nmap trivy   # install them with pacman, apt, dnf, brew or winget
    ego install --all        # everything that is missing
    ./install.sh --with-tools

The `armory` tool does the same from inside ego (it asks for your password through polkit).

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
| 25 | `legion` | Roman numerals | Numbers to Roman numerals and back, with the breakdown and a check for bad forms |
| 26 | `meridian` | Time zones | One moment in several time zones, with offsets and daylight saving |
| 27 | `tempo` | Duration converter | 1h30m, 5400, 01:30:00 or PT1H30M in every form, and when it ends from now |
| 28 | `sheet` | Markdown table → CSV | A table from a README or a note as CSV, | escapes handled |
| 29 | `ladder` | Version compare | Sort versions the semantic-versioning way, check them against a range like ^1.2 or >=2 <3, and see the next bumps |

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 30 | `sieve` | Regex tester | Every match with its groups and position |
| 31 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 32 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 33 | `shift` | Caesar and ROT13 | Shift letters, or show all 25 shifts to crack one |
| 34 | `telegraph` | Morse code | Text to Morse and back |
| 35 | `bits` | Text to binary | Text as bits and back |
| 36 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 37 | `filler` | Lorem ipsum | Placeholder text in paragraphs |
| 38 | `order` | Sort lines | Alphabetical, natural, numeric, by length, reversed or shuffled |
| 39 | `swap` | Find and replace | Plain or regex replace with a count of changes |
| 40 | `fold` | Wrap text | Rewrap paragraphs to a width, optionally indented |
| 41 | `banner` | Block letters | Big block text like the ego logo, mirrored if you like, and safe to paste where spaces get eaten |
| 42 | `ghost` | Hidden characters | Zero-width, bidi, tag and look-alike characters hiding in text, with a cleaned copy (Trojan Source, ASCII smuggling, homoglyphs) |
| 43 | `callsign` | Phonetic alphabet | Spell text the NATO way (Alfa, Bravo…) for phone calls and serial numbers, and back |
| 44 | `nameplate` | Slug maker | Turn a title into a URL slug, file name, snake_case and kebab-case, accents removed |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 45 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 46 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 47 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 48 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 49 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 50 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 51 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 52 | `raw` | Hexdump | Bytes as hex and text |
| 53 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 54 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 55 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 56 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 57 | `palette` | Image palette | Size, mode and the dominant colors of an image with their share |
| 58 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 59 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 60 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 61 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 62 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |
| 63 | `chronicle` | Git repository summary | Branch, remotes, commit count, top authors, recent commits and uncommitted work |
| 64 | `volume` | Lines of code | Files, lines, blank and comment lines per language in a folder |
| 65 | `decipher` | QR and barcode reader | Reads every QR code and barcode in an image (EAN, Code 128, Data Matrix, PDF417…) |
| 66 | `kin` | Similar images | Groups pictures that look alike even when resized, recompressed or slightly edited |
| 67 | `folio` | PDF merge | Joins several PDFs into one, in the order given |
| 68 | `sever` | PDF pages | Copies chosen pages (1-3,5,8-) into a new PDF; the original stays |
| 69 | `recast` | Image convert | New format and size in a copy, metadata removed; the original stays |
| 70 | `etch` | Image to ASCII art | A picture drawn with characters, for a README, a chat or a terminal banner |
| 71 | `vault` | SQLite inspector | Tables, row counts, columns and settings of a SQLite database, opened read-only |
| 72 | `parallax` | Compare two folders | Files only on one side and files that differ, e.g. a backup against the original |
| 73 | `manifest` | Project dependencies | Every dependency a project declares: package.json, pyproject, requirements, Cargo, go.mod, composer, Gemfile |
| 74 | `charter` | License detector | Which open source license a project uses, who holds the copyright, and what it asks of you |
| 75 | `memo` | Office document inspector | Macros, remote templates, DDE fields, embedded objects, hidden sheets, tracked changes and author details of Word, Excel and PowerPoint files |
| 76 | `blindfold` | gitignore check | Which rule ignores a path, files that are committed although ignored, and secret-looking files git would still pick up |
| 77 | `agenda` | Calendar file | Events in an .ics calendar file: when, where, repeats and reminders, oldest to newest |
| 78 | `testimony` | Full metadata | Every metadata field of almost any file (photos, PDF, Office, video, audio) with exiftool, or a copy with all of it removed |
| 79 | `reel` | Media details | Duration, codecs, resolution, frame rate, audio channels, languages and chapters of a video or audio file |
| 80 | `scribe` | Text from an image | Reads the text in a screenshot, photo or scan with tesseract OCR |
| 81 | `strata` | Embedded files | Files and signatures hidden inside firmware, images or blobs, by offset, with binwalk |
| 82 | `sentinel` | Certificate file | Subject, issuer, names, expiry and fingerprint of a PEM or DER certificate or a whole chain, with openssl |
| 83 | `oath` | Signature check | Whether a download matches its .sig or .asc signature, and who signed it, with gpg |
| 84 | `hoard` | Archive inspector | Contents of 7z, RAR, TAR, ISO, CAB and other archives without unpacking, with 7-Zip, path tricks flagged |
| 85 | `decibel` | Audio loudness | Integrated loudness (LUFS), range and true peak by EBU R128, how far from streaming targets, and the silent parts, with ffmpeg |
| 86 | `emblem` | PGP key inspector | Who a PGP public key belongs to, its algorithm, size, expiry and fingerprint, without importing it |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 87 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 88 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 89 | `facade` | HTTP headers | Response headers and a security score |
| 90 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 91 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 92 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 93 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 94 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 95 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 96 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 97 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 98 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 99 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |
| 100 | `muzzle` | Defang and refang | Make URLs, IPs and emails unclickable for reports, or restore them |
| 101 | `rinse` | Tracking URL cleaner | Strips tracking parameters and unwraps Google, Facebook and Outlook redirects in a whole text |
| 102 | `postmark` | Email header analyzer | Route, delays, SPF/DKIM/DMARC results and spoofing signs from raw headers |
| 103 | `summons` | Discord invite | Public server info behind an invite: name, members online, channel, expiry |
| 104 | `arcade` | Roblox game | A game's visits, players online, favorites and dates, from a place link or ID |
| 105 | `guild` | Roblox group | A community's members, owner, entry rules and shout |
| 106 | `forge` | GitHub repository | Stars, forks, language, license, last push and latest release |
| 107 | `mailbox` | Email address check | Syntax, whether the domain takes mail, disposable or free provider, role address |
| 108 | `keystone` | DNSSEC check | Whether a domain's DNS answers are signed and validate, with keys, algorithms and the parent's DS record |
| 109 | `doppelganger` | Look-alike domains | Registered domains that differ from yours by a typo, a swapped letter, a look-alike character or another ending, with mail servers flagged |
| 110 | `squatter` | Subdomain takeover | Subdomains whose CNAME points to a deleted cloud service (GitHub Pages, Heroku, S3, Azure...) that someone else could claim |
| 111 | `palisade` | CSP and cookie check | A site's Content-Security-Policy and cookie flags: what would let injected scripts run or cookies leak |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 112 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 113 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 114 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 115 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 116 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 117 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 118 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 119 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 120 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 121 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 122 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 123 | `maker` | MAC vendor | Which company made a network card, from its MAC address |
| 124 | `atlas` | IP location | Approximate country, city, time zone and network of an IP address (empty: your own) |
| 125 | `stopwatch` | HTTP timing | Where the time goes: DNS, connect, TLS, first byte and download |
| 126 | `sediment` | Packet capture summary | Protocols, top conversations, DNS lookups, web hosts and TLS names in a .pcap file, with tshark |
| 127 | `pillory` | IP blocklists | Whether an IP (your mail server, your home IP) is on spam blocklists (DNSBL), is a Tor exit or in Spamhaus DROP |
| 128 | `hexad` | IPv6 inspector | Full and short form, type and scope, reverse DNS name, and the MAC or IPv4 address hidden inside |
| 129 | `doublet` | ARP conflict check | One hardware address answering for several IPs, above all the router's: the sign of ARP spoofing (a man in the middle) or an IP conflict |
| 130 | `switchboard` | DNS setup | Which DNS servers this machine really asks, who runs them, and whether the lookups are encrypted |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 131 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 132 | `percent` | URL encoding | Percent-encode and decode |
| 133 | `hex` | Hex | Text to hex and back |
| 134 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 135 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 136 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 137 | `entities` | HTML entities | < > & " and back |
| 138 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 139 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |
| 140 | `spectrum` | Base32, Base85, Ascii85 | Encode or decode the other base encodings |
| 141 | `quoted` | Quoted-printable | Quoted-printable and MIME encoded words (=?UTF-8?B?…?=) from e-mails, both ways |
| 142 | `codex` | Classic ciphers | Atbash, ROT47, Vigenère and XOR both ways, plus single-byte XOR solving for puzzles and CTFs |
| 143 | `unravel` | Script unraveller | Peels Base64, gzip, hex, char codes and PowerShell -EncodedCommand off a suspicious script, layer by layer, and lists the URLs and IPs inside |
| 144 | `cairn` | Base58 | Base58 and Base58Check as used by Bitcoin addresses, IPFS hashes and Solana keys, with the checksum verified |
| 145 | `loom` | Protobuf decoder | Read a Protocol Buffers message without its .proto schema: field numbers, numbers, text and nested messages |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 146 | `key` | Password generator | Cryptographically strong passwords |
| 147 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 148 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 149 | `token` | Random token | For API keys, secrets, salts |
| 150 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 151 | `beacon` | Wi-Fi QR code | Guests join your network by scanning, no typing (nothing is saved to disk) |
| 152 | `time` | Timestamp | Unix time and dates both ways, empty for now |
| 153 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 154 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 155 | `dice` | Dice and random numbers | Roll dice like 3d6+2, or pick numbers in a range |
| 156 | `audit` | IBAN and card number check | Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit |
| 157 | `extras` | Test data | Made-up people and orders as JSON, CSV or SQL for testing; e-mails use example.com, phones are fictional |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 158 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 159 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 160 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 161 | `crowd` | Top processes | What uses your CPU and memory right now |
| 162 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 163 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 164 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 165 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 166 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |
| 167 | `keyring` | SSH key audit | Your SSH keys: type, strength, passphrase, file permissions and authorized_keys |
| 168 | `terrain` | Disks | Every mounted disk: size, used, free and a warning when one is nearly full |
| 169 | `armory` | Outside programs | Which outside programs the security and media tools use (nmap, trivy, exiftool...), and installs the missing ones |
| 170 | `airwaves` | Wi-Fi around you | Nearby Wi-Fi networks with signal, channel and security; open and outdated ones flagged |
| 171 | `tether` | USB devices | Everything plugged in over USB: maker, product, speed and the driver it uses |
| 172 | `casualties` | Failed services | systemd services that crashed or failed to start, and this boot's error messages |
| 173 | `dawn` | Boot time | How long the last boot took (firmware, loader, kernel, userspace) and the slowest services, with systemd-analyze |
| 174 | `almanac` | Scheduled jobs | Everything that runs on a timer: cron tables and systemd timers, with jobs that download, hide or run from temp folders flagged |

### flipper

| # | codename | tool | what it does |
|---|---|---|---|
| 175 | `dolphin` | Flipper status | Firmware, hardware, battery and SD card of a Flipper Zero on USB |
| 176 | `burrow` | Flipper files | Browse the Flipper's SD card: folders and files with sizes |
| 177 | `stash` | Flipper backup | Copies a Flipper folder to this computer and checks every file with MD5 |
| 178 | `hatchery` | Flipper apps | Installed apps (.fap) by category, with sizes |
| 179 | `whisper` | Flipper log | Records what the Flipper logs for a few seconds, for chasing app or radio problems |
| 180 | `parcel` | Flipper upload | Sends a file from this computer to the Flipper and verifies it with MD5 |
| 181 | `scroll` | Flipper file reader | Explains .sub, .ir, .nfc, .rfid and .ibtn files, local or on the Flipper |

### Flipper Zero

Plug the Flipper in over USB (unlocked, no app running, qFlipper closed) and the flipper tools find it on their own; the port field is only for when you have more than one. They talk to the Flipper's own command line, so any firmware works (official, Momentum, Unleashed). Backups and uploads are checked file by file with MD5. The default backup mode keeps one mirror folder and only downloads new and changed files. USB moves about 130 KB/s, so a backup over 500 MB stops with an estimate instead of running for hours: use a card reader for the whole SD card. On Linux the serial port needs your user in the `uucp` (Arch) or `dialout` (Debian, Ubuntu) group. Nothing here transmits radio, infrared or BadUSB: ego reads, backs up and explains your files.

### security

| # | codename | tool | what it does |
|---|---|---|---|
| 182 | `sonar` | Port and service scan | Open ports, services and versions with nmap, read from its XML output |
| 183 | `temper` | TLS audit | Protocols, ciphers, certificate and known TLS weaknesses of a server, graded with testssl.sh |
| 184 | `cipher` | TLS ciphers | Quick list of protocols and ciphers a server accepts, weak ones marked, with sslscan |
| 185 | `handshake` | SSH audit | Key exchange, host keys, ciphers and MACs of an SSH server with what to remove, via ssh-audit |
| 186 | `sweep` | Vulnerability templates | Known vulnerabilities, exposures and misconfigurations of a website with nuclei templates (no DoS, fuzzing or brute force) |
| 187 | `probe` | Web server check | Outdated server software, risky files and missing hardening on a web server, with nikto (DoS tests off) |
| 188 | `tunnel` | Hidden paths | Forgotten files and folders on your website (backups, .git, admin panels) with ffuf |
| 189 | `badge` | Web technologies | Server, framework, CMS, libraries and their versions behind a website, with whatweb |
| 190 | `shield` | Firewall detection | Whether a website sits behind a web application firewall or CDN, and which one |
| 191 | `triage` | Vulnerable dependencies | Known CVEs in a project's dependencies, plus leaked secrets and risky Dockerfile or Terraform settings, with trivy |
| 192 | `informant` | Secrets in git history | Passwords, keys and tokens ever committed to a repository, even if deleted since, with gitleaks (values redacted) |
| 193 | `inspection` | Hardening audit | How well this Linux machine is hardened: warnings, suggestions and a score, with Lynis |
| 194 | `omen` | YARA scan | Match files against YARA rules, e.g. malware signatures you downloaded or wrote |
| 195 | `armor` | Binary hardening | Which exploit mitigations a program was built with: RELRO, canary, NX, PIE, FORTIFY, CFI |
| 196 | `bulwark` | Kernel hardening | Kernel and network settings (sysctl), lockdown and Secure Boot of this Linux machine, with the lines to fix them |
| 197 | `elevator` | SUID audit | Programs that run with root or group rights (SUID/SGID): unusual ones and known escape hatches flagged |
| 198 | `cellar` | Shared folders | Windows and Samba shares a server offers to anyone without a password, and which ones can be read |
| 199 | `chatter` | SNMP exposure | Whether a router, printer or NAS answers SNMP with a community string, and what it tells |
| 200 | `droid` | Android app inspector | Package, version, permissions, debuggable and backup flags, packers and obfuscators of an APK; deep mode also finds secrets and URLs |
| 201 | `bulletin` | CVE details | What a CVE is, how severe, whether it is exploited in the wild (CISA KEV) and how likely (EPSS) |
| 202 | `oracle` | Package vulnerabilities | Known vulnerabilities of one package version from OSV.dev (PyPI, npm, crates.io, Go, Maven and more) |
| 203 | `breach` | Leaked password check | Whether a password appears in known data breaches (Have I Been Pwned); only 5 characters of its SHA-1 hash leave this computer |
| 204 | `antidote` | Virus scan | Scans a file or folder for known malware with ClamAV; nothing is uploaded anywhere |
| 205 | `pulpit` | WordPress check | WordPress version, theme, plugins, exposed backups and readme files of your site, with WPScan (passive, no user enumeration) |
| 206 | `harbor` | Container audit | Running containers that are privileged, run as root, use the host network, mount the Docker socket or publish ports to everyone |
| 207 | `gatehouse` | SSH server settings | The SSH server settings of this machine (or a pasted sshd_config) against a hardened baseline |
| 208 | `advisory` | Vulnerable packages | Installed system packages with known vulnerabilities and whether an update fixes them (arch-audit or debsecan) |
| 209 | `roster` | Local accounts | Who can log in to this machine: root-equivalent users, accounts without a password, admin group members and odd home folders |
| 210 | `loose` | World-writable files | Files and folders any user can change: writable configs, scripts and folders without the sticky bit are how others plant code |
| 211 | `signpost` | Hosts file | Entries in the hosts file that send well-known sites (updates, banks, antivirus) somewhere else |
| 212 | `bastion` | Boot and kernel trust | Secure Boot, kernel lockdown, module signature enforcement and why the kernel is tainted (unsigned or out-of-tree drivers) |
| 213 | `fortress` | Service sandboxing | How exposed each systemd service is (0 = locked down, 10 = full access), from systemd-analyze security, worst first |

The scanners in this category only run after you confirm that the target is yours or that you have written permission to test it. Targets are checked before they reach the scanner (one host or a network up to /24, no option injection), DoS, fuzzing, brute force and default-login templates are switched off, and request rates are kept low. The local tools (trivy, gitleaks, Lynis, YARA, checksec, kernel hardening, SUID audit, Android app inspector) look at your own projects, apps and machine. The lookups (CVE details, package vulnerabilities, leaked password check) only read public databases; the password check sends nothing but the first 5 characters of the password's SHA-1 hash.

## Scope

ego looks at things you own: your files, your machine, your devices, your domains, plus public facts about servers, games, groups and repositories. The network and security tools are meant for your own systems or ones you are authorized to test. There are no tools for tracking people, cracking passwords, brute-forcing logins, exploiting or flooding systems, and none will be added.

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
