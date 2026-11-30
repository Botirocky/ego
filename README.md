# ego

A terminal workshop for looking into your own files, data, domains, network and security. 203 tools in one searchable place, each with a codename, a form and a saved result.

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

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 29 | `sieve` | Regex tester | Every match with its groups and position |
| 30 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 31 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 32 | `shift` | Caesar and ROT13 | Shift letters, or show all 25 shifts to crack one |
| 33 | `telegraph` | Morse code | Text to Morse and back |
| 34 | `bits` | Text to binary | Text as bits and back |
| 35 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 36 | `filler` | Lorem ipsum | Placeholder text in paragraphs |
| 37 | `order` | Sort lines | Alphabetical, natural, numeric, by length, reversed or shuffled |
| 38 | `swap` | Find and replace | Plain or regex replace with a count of changes |
| 39 | `fold` | Wrap text | Rewrap paragraphs to a width, optionally indented |
| 40 | `banner` | Block letters | Big block text like the ego logo, mirrored if you like, and safe to paste where spaces get eaten |
| 41 | `ghost` | Hidden characters | Zero-width, bidi, tag and look-alike characters hiding in text, with a cleaned copy (Trojan Source, ASCII smuggling, homoglyphs) |
| 42 | `callsign` | Phonetic alphabet | Spell text the NATO way (Alfa, Bravo…) for phone calls and serial numbers, and back |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 43 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 44 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 45 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 46 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 47 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 48 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 49 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 50 | `raw` | Hexdump | Bytes as hex and text |
| 51 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 52 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 53 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 54 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 55 | `palette` | Image palette | Size, mode and the dominant colors of an image with their share |
| 56 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 57 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 58 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 59 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 60 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |
| 61 | `chronicle` | Git repository summary | Branch, remotes, commit count, top authors, recent commits and uncommitted work |
| 62 | `volume` | Lines of code | Files, lines, blank and comment lines per language in a folder |
| 63 | `decipher` | QR and barcode reader | Reads every QR code and barcode in an image (EAN, Code 128, Data Matrix, PDF417…) |
| 64 | `kin` | Similar images | Groups pictures that look alike even when resized, recompressed or slightly edited |
| 65 | `folio` | PDF merge | Joins several PDFs into one, in the order given |
| 66 | `sever` | PDF pages | Copies chosen pages (1-3,5,8-) into a new PDF; the original stays |
| 67 | `recast` | Image convert | New format and size in a copy, metadata removed; the original stays |
| 68 | `etch` | Image to ASCII art | A picture drawn with characters, for a README, a chat or a terminal banner |
| 69 | `vault` | SQLite inspector | Tables, row counts, columns and settings of a SQLite database, opened read-only |
| 70 | `parallax` | Compare two folders | Files only on one side and files that differ, e.g. a backup against the original |
| 71 | `manifest` | Project dependencies | Every dependency a project declares: package.json, pyproject, requirements, Cargo, go.mod, composer, Gemfile |
| 72 | `charter` | License detector | Which open source license a project uses, who holds the copyright, and what it asks of you |
| 73 | `memo` | Office document inspector | Macros, remote templates, DDE fields, embedded objects, hidden sheets, tracked changes and author details of Word, Excel and PowerPoint files |
| 74 | `testimony` | Full metadata | Every metadata field of almost any file (photos, PDF, Office, video, audio) with exiftool, or a copy with all of it removed |
| 75 | `reel` | Media details | Duration, codecs, resolution, frame rate, audio channels, languages and chapters of a video or audio file |
| 76 | `scribe` | Text from an image | Reads the text in a screenshot, photo or scan with tesseract OCR |
| 77 | `strata` | Embedded files | Files and signatures hidden inside firmware, images or blobs, by offset, with binwalk |
| 78 | `sentinel` | Certificate file | Subject, issuer, names, expiry and fingerprint of a PEM or DER certificate or a whole chain, with openssl |
| 79 | `oath` | Signature check | Whether a download matches its .sig or .asc signature, and who signed it, with gpg |
| 80 | `hoard` | Archive inspector | Contents of 7z, RAR, TAR, ISO, CAB and other archives without unpacking, with 7-Zip, path tricks flagged |
| 81 | `decibel` | Audio loudness | Integrated loudness (LUFS), range and true peak by EBU R128, how far from streaming targets, and the silent parts, with ffmpeg |
| 82 | `emblem` | PGP key inspector | Who a PGP public key belongs to, its algorithm, size, expiry and fingerprint, without importing it |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 83 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 84 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 85 | `facade` | HTTP headers | Response headers and a security score |
| 86 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 87 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 88 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 89 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 90 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 91 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 92 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 93 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 94 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 95 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |
| 96 | `muzzle` | Defang and refang | Make URLs, IPs and emails unclickable for reports, or restore them |
| 97 | `rinse` | Tracking URL cleaner | Strips tracking parameters and unwraps Google, Facebook and Outlook redirects in a whole text |
| 98 | `postmark` | Email header analyzer | Route, delays, SPF/DKIM/DMARC results and spoofing signs from raw headers |
| 99 | `summons` | Discord invite | Public server info behind an invite: name, members online, channel, expiry |
| 100 | `arcade` | Roblox game | A game's visits, players online, favorites and dates, from a place link or ID |
| 101 | `guild` | Roblox group | A community's members, owner, entry rules and shout |
| 102 | `forge` | GitHub repository | Stars, forks, language, license, last push and latest release |
| 103 | `mailbox` | Email address check | Syntax, whether the domain takes mail, disposable or free provider, role address |
| 104 | `keystone` | DNSSEC check | Whether a domain's DNS answers are signed and validate, with keys, algorithms and the parent's DS record |
| 105 | `doppelganger` | Look-alike domains | Registered domains that differ from yours by a typo, a swapped letter, a look-alike character or another ending, with mail servers flagged |
| 106 | `squatter` | Subdomain takeover | Subdomains whose CNAME points to a deleted cloud service (GitHub Pages, Heroku, S3, Azure...) that someone else could claim |
| 107 | `palisade` | CSP and cookie check | A site's Content-Security-Policy and cookie flags: what would let injected scripts run or cookies leak |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 108 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 109 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 110 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 111 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 112 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 113 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 114 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 115 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 116 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 117 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 118 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 119 | `maker` | MAC vendor | Which company made a network card, from its MAC address |
| 120 | `atlas` | IP location | Approximate country, city, time zone and network of an IP address (empty: your own) |
| 121 | `stopwatch` | HTTP timing | Where the time goes: DNS, connect, TLS, first byte and download |
| 122 | `sediment` | Packet capture summary | Protocols, top conversations, DNS lookups, web hosts and TLS names in a .pcap file, with tshark |
| 123 | `pillory` | IP blocklists | Whether an IP (your mail server, your home IP) is on spam blocklists (DNSBL), is a Tor exit or in Spamhaus DROP |
| 124 | `hexad` | IPv6 inspector | Full and short form, type and scope, reverse DNS name, and the MAC or IPv4 address hidden inside |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 125 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 126 | `percent` | URL encoding | Percent-encode and decode |
| 127 | `hex` | Hex | Text to hex and back |
| 128 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 129 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 130 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 131 | `entities` | HTML entities | < > & " and back |
| 132 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 133 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |
| 134 | `spectrum` | Base32, Base85, Ascii85 | Encode or decode the other base encodings |
| 135 | `quoted` | Quoted-printable | Quoted-printable and MIME encoded words (=?UTF-8?B?…?=) from e-mails, both ways |
| 136 | `codex` | Classic ciphers | Atbash, ROT47, Vigenère and XOR both ways, plus single-byte XOR solving for puzzles and CTFs |
| 137 | `unravel` | Script unraveller | Peels Base64, gzip, hex, char codes and PowerShell -EncodedCommand off a suspicious script, layer by layer, and lists the URLs and IPs inside |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 138 | `key` | Password generator | Cryptographically strong passwords |
| 139 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 140 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 141 | `token` | Random token | For API keys, secrets, salts |
| 142 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 143 | `beacon` | Wi-Fi QR code | Guests join your network by scanning, no typing (nothing is saved to disk) |
| 144 | `time` | Timestamp | Unix time and dates both ways, empty for now |
| 145 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 146 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 147 | `dice` | Dice and random numbers | Roll dice like 3d6+2, or pick numbers in a range |
| 148 | `audit` | IBAN and card number check | Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit |
| 149 | `extras` | Test data | Made-up people and orders as JSON, CSV or SQL for testing; e-mails use example.com, phones are fictional |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 150 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 151 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 152 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 153 | `crowd` | Top processes | What uses your CPU and memory right now |
| 154 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 155 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 156 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 157 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 158 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |
| 159 | `keyring` | SSH key audit | Your SSH keys: type, strength, passphrase, file permissions and authorized_keys |
| 160 | `terrain` | Disks | Every mounted disk: size, used, free and a warning when one is nearly full |
| 161 | `armory` | Outside programs | Which outside programs the security and media tools use (nmap, trivy, exiftool...), and installs the missing ones |
| 162 | `airwaves` | Wi-Fi around you | Nearby Wi-Fi networks with signal, channel and security; open and outdated ones flagged |
| 163 | `tether` | USB devices | Everything plugged in over USB: maker, product, speed and the driver it uses |
| 164 | `casualties` | Failed services | systemd services that crashed or failed to start, and this boot's error messages |
| 165 | `dawn` | Boot time | How long the last boot took (firmware, loader, kernel, userspace) and the slowest services, with systemd-analyze |
| 166 | `almanac` | Scheduled jobs | Everything that runs on a timer: cron tables and systemd timers, with jobs that download, hide or run from temp folders flagged |

### flipper

| # | codename | tool | what it does |
|---|---|---|---|
| 167 | `dolphin` | Flipper status | Firmware, hardware, battery and SD card of a Flipper Zero on USB |
| 168 | `burrow` | Flipper files | Browse the Flipper's SD card: folders and files with sizes |
| 169 | `stash` | Flipper backup | Copies a Flipper folder to this computer and checks every file with MD5 |
| 170 | `hatchery` | Flipper apps | Installed apps (.fap) by category, with sizes |
| 171 | `whisper` | Flipper log | Records what the Flipper logs for a few seconds, for chasing app or radio problems |
| 172 | `parcel` | Flipper upload | Sends a file from this computer to the Flipper and verifies it with MD5 |
| 173 | `scroll` | Flipper file reader | Explains .sub, .ir, .nfc, .rfid and .ibtn files, local or on the Flipper |

### Flipper Zero

Plug the Flipper in over USB (unlocked, no app running, qFlipper closed) and the flipper tools find it on their own; the port field is only for when you have more than one. They talk to the Flipper's own command line, so any firmware works (official, Momentum, Unleashed). Backups and uploads are checked file by file with MD5. The default backup mode keeps one mirror folder and only downloads new and changed files. USB moves about 130 KB/s, so a backup over 500 MB stops with an estimate instead of running for hours: use a card reader for the whole SD card. On Linux the serial port needs your user in the `uucp` (Arch) or `dialout` (Debian, Ubuntu) group. Nothing here transmits radio, infrared or BadUSB: ego reads, backs up and explains your files.

### security

| # | codename | tool | what it does |
|---|---|---|---|
| 174 | `sonar` | Port and service scan | Open ports, services and versions with nmap, read from its XML output |
| 175 | `temper` | TLS audit | Protocols, ciphers, certificate and known TLS weaknesses of a server, graded with testssl.sh |
| 176 | `cipher` | TLS ciphers | Quick list of protocols and ciphers a server accepts, weak ones marked, with sslscan |
| 177 | `handshake` | SSH audit | Key exchange, host keys, ciphers and MACs of an SSH server with what to remove, via ssh-audit |
| 178 | `sweep` | Vulnerability templates | Known vulnerabilities, exposures and misconfigurations of a website with nuclei templates (no DoS, fuzzing or brute force) |
| 179 | `probe` | Web server check | Outdated server software, risky files and missing hardening on a web server, with nikto (DoS tests off) |
| 180 | `tunnel` | Hidden paths | Forgotten files and folders on your website (backups, .git, admin panels) with ffuf |
| 181 | `badge` | Web technologies | Server, framework, CMS, libraries and their versions behind a website, with whatweb |
| 182 | `shield` | Firewall detection | Whether a website sits behind a web application firewall or CDN, and which one |
| 183 | `triage` | Vulnerable dependencies | Known CVEs in a project's dependencies, plus leaked secrets and risky Dockerfile or Terraform settings, with trivy |
| 184 | `informant` | Secrets in git history | Passwords, keys and tokens ever committed to a repository, even if deleted since, with gitleaks (values redacted) |
| 185 | `inspection` | Hardening audit | How well this Linux machine is hardened: warnings, suggestions and a score, with Lynis |
| 186 | `omen` | YARA scan | Match files against YARA rules, e.g. malware signatures you downloaded or wrote |
| 187 | `armor` | Binary hardening | Which exploit mitigations a program was built with: RELRO, canary, NX, PIE, FORTIFY, CFI |
| 188 | `bulwark` | Kernel hardening | Kernel and network settings (sysctl), lockdown and Secure Boot of this Linux machine, with the lines to fix them |
| 189 | `elevator` | SUID audit | Programs that run with root or group rights (SUID/SGID): unusual ones and known escape hatches flagged |
| 190 | `cellar` | Shared folders | Windows and Samba shares a server offers to anyone without a password, and which ones can be read |
| 191 | `chatter` | SNMP exposure | Whether a router, printer or NAS answers SNMP with a community string, and what it tells |
| 192 | `droid` | Android app inspector | Package, version, permissions, debuggable and backup flags, packers and obfuscators of an APK; deep mode also finds secrets and URLs |
| 193 | `bulletin` | CVE details | What a CVE is, how severe, whether it is exploited in the wild (CISA KEV) and how likely (EPSS) |
| 194 | `oracle` | Package vulnerabilities | Known vulnerabilities of one package version from OSV.dev (PyPI, npm, crates.io, Go, Maven and more) |
| 195 | `breach` | Leaked password check | Whether a password appears in known data breaches (Have I Been Pwned); only 5 characters of its SHA-1 hash leave this computer |
| 196 | `antidote` | Virus scan | Scans a file or folder for known malware with ClamAV; nothing is uploaded anywhere |
| 197 | `pulpit` | WordPress check | WordPress version, theme, plugins, exposed backups and readme files of your site, with WPScan (passive, no user enumeration) |
| 198 | `harbor` | Container audit | Running containers that are privileged, run as root, use the host network, mount the Docker socket or publish ports to everyone |
| 199 | `gatehouse` | SSH server settings | The SSH server settings of this machine (or a pasted sshd_config) against a hardened baseline |
| 200 | `advisory` | Vulnerable packages | Installed system packages with known vulnerabilities and whether an update fixes them (arch-audit or debsecan) |
| 201 | `roster` | Local accounts | Who can log in to this machine: root-equivalent users, accounts without a password, admin group members and odd home folders |
| 202 | `loose` | World-writable files | Files and folders any user can change: writable configs, scripts and folders without the sticky bit are how others plant code |
| 203 | `signpost` | Hosts file | Entries in the hosts file that send well-known sites (updates, banks, antivirus) somewhere else |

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
