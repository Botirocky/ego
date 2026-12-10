# ego

A terminal workshop for looking into your own files, data, domains, network and security. 319 tools in one searchable place, each with a codename, a form and a saved result.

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

Arch Linux, from the AUR:

    yay -S ego-tui

Any system with Python 3.12+, from PyPI:

    pipx install ego-tui      # or: uv tool install ego-tui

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
| 30 | `gauge` | Unit converter | A value in every unit of its kind: length, mass, volume, area, speed, pressure, energy, power, angle and temperature |
| 31 | `lattice` | Bit calculator | AND, OR, XOR, NOT and shifts of two numbers with every bit shown, which bits are set, for registers and flags |
| 32 | `lens` | Aspect ratio | Simplify a size like 1920x1080 to its ratio and name, and get the other side for a new width or height |
| 33 | `stripe` | Resistor color code | Color bands to ohms, or ohms to the bands to look for, with the nearest E12 and E24 values |
| 34 | `volta` | Circuit helper | LED series resistor, voltage divider and Ohm's law, with the nearest real resistor and the power it burns |
| 35 | `courier` | Transfer time | How long a download or copy takes at a given speed, and the same size on common links and drives |
| 36 | `tithe` | Percent calculator | X% of Y, what percent X is of Y, the change from X to Y, and Y raised or cut by X% |
| 37 | `yield` | Loan and savings | Monthly payment, total cost and a yearly schedule for a loan, or how savings grow with interest and monthly deposits |
| 38 | `furlough` | Workday calculator | Add or subtract working days from a date, or count working days between two dates, skipping weekends and holidays (Hungarian built in) |
| 39 | `meter` | Electricity cost | What devices cost to run per day, month and year from their watts and hours, with the total and the biggest eater |
| 40 | `nightfall` | Sun and moon | Sunrise, sunset, civil, nautical and astronomical twilight, the dark hours for stargazing, and the moon phase for a place and day, offline |
| 41 | `glare` | Color contrast | WCAG 2 contrast between a text color and its background, which levels pass, and the nearest text color that would pass |
| 42 | `stride` | Running pace | Pace, speed or finish time from the other two, per km and per mile, plus predicted 5k, 10k, half and marathon times |
| 43 | `swatches` | Colors in CSS | Every color a stylesheet uses, how often, and pairs so close they are probably the same color |
| 44 | `beads` | JSON Lines | A .jsonl / NDJSON log or export: records, broken lines, every key with how often it appears and its types |
| 45 | `tab` | Split the bill | A bill shared between people with a tip, rounded to coins or notes so the shares add up exactly |
| 46 | `slate` | Timecode | SMPTE timecode, frame count and seconds into each other, drop-frame 29.97 included |
| 47 | `toll` | Trip cost | Fuel or electricity for a drive: how much it uses, what it costs, per person and per kilometre |
| 48 | `steelyard` | Unit price | Which pack is really cheaper: price per kg, litre or piece, and how much more each one costs |
| 49 | `mist` | Dew point | Dew or frost point, absolute humidity and heat index from temperature and humidity, with a dew warning for optics |

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 50 | `sieve` | Regex tester | Every match with its groups and position |
| 51 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 52 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 53 | `shift` | Caesar and ROT13 | Shift letters, or show all 25 shifts to crack one |
| 54 | `telegraph` | Morse code | Text to Morse and back |
| 55 | `bits` | Text to binary | Text as bits and back |
| 56 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 57 | `filler` | Lorem ipsum | Placeholder text in paragraphs |
| 58 | `order` | Sort lines | Alphabetical, natural, numeric, by length, reversed or shuffled |
| 59 | `swap` | Find and replace | Plain or regex replace with a count of changes |
| 60 | `fold` | Wrap text | Rewrap paragraphs to a width, optionally indented |
| 61 | `banner` | Block letters | Big block text like the ego logo, mirrored if you like, and safe to paste where spaces get eaten |
| 62 | `ghost` | Hidden characters | Zero-width, bidi, tag and look-alike characters hiding in text, with a cleaned copy (Trojan Source, ASCII smuggling, homoglyphs) |
| 63 | `callsign` | Phonetic alphabet | Spell text the NATO way (Alfa, Bravo…) for phone calls and serial numbers, and back |
| 64 | `nameplate` | Slug maker | Turn a title into a URL slug, file name, snake_case and kebab-case, accents removed |
| 65 | `harvest` | Word frequency | The most used words in a text with counts and share, common filler words skipped if you like |
| 66 | `lucid` | Readability | Flesch reading ease, school grade, sentence length and the longest sentences of an English text |
| 67 | `herald` | Commit message check | Subject length, imperative mood, Conventional Commits type and scope, blank line and body width of commit messages |
| 68 | `recital` | Number in words | Write a number out in English words, as an ordinal, and in cheque style |
| 69 | `trawl` | Extract indicators | Pull every URL, e-mail, IP, MAC, hash, CVE and domain out of a log or report, defanged ones too |
| 70 | `likeness` | String similarity | How alike two strings are: edit distance, Jaro-Winkler, shared words and character trigrams, with and without case and accents |
| 71 | `contents` | Markdown contents | A table of contents from the headings of a Markdown document, with GitHub-style anchor links |
| 72 | `cue` | Subtitle timing | Shift SRT or WebVTT subtitles earlier or later, or stretch them between frame rates, and renumber the cues |
| 73 | `rosetta` | Transliterate | Cyrillic and Greek into Latin letters, optionally with every accent removed too |
| 74 | `pulp` | HTML to text | Readable text from HTML: scripts and styles dropped, headings and lists kept, links listed at the end |
| 75 | `stencil` | Fill a template | {{name}} placeholders filled from name=value lines, with the missing and unused names listed |
| 76 | `glossary` | Acronyms | Every abbreviation in a document, how often it appears, where it is first used and whether it is ever spelled out |
| 77 | `trellis` | Markdown table | A ragged Markdown, tab-separated or pasted spreadsheet table lined up into a neat Markdown table |
| 78 | `blackout` | Redact | Hide e-mails, IPs, MACs, phone numbers, IBANs, card numbers, tokens, passwords and home folders before sharing a log |
| 79 | `masonry` | Text columns | Lines a CSV, TSV or space-separated text up into neat columns, numbers right-aligned |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 80 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 81 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 82 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 83 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 84 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 85 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 86 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 87 | `raw` | Hexdump | Bytes as hex and text |
| 88 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 89 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 90 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 91 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 92 | `palette` | Image palette | Size, mode and the dominant colors of an image with their share |
| 93 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 94 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 95 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 96 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 97 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |
| 98 | `chronicle` | Git repository summary | Branch, remotes, commit count, top authors, recent commits and uncommitted work |
| 99 | `volume` | Lines of code | Files, lines, blank and comment lines per language in a folder |
| 100 | `decipher` | QR and barcode reader | Reads every QR code and barcode in an image (EAN, Code 128, Data Matrix, PDF417…) |
| 101 | `kin` | Similar images | Groups pictures that look alike even when resized, recompressed or slightly edited |
| 102 | `folio` | PDF merge | Joins several PDFs into one, in the order given |
| 103 | `sever` | PDF pages | Copies chosen pages (1-3,5,8-) into a new PDF; the original stays |
| 104 | `recast` | Image convert | New format and size in a copy, metadata removed; the original stays |
| 105 | `etch` | Image to ASCII art | A picture drawn with characters, for a README, a chat or a terminal banner |
| 106 | `vault` | SQLite inspector | Tables, row counts, columns and settings of a SQLite database, opened read-only |
| 107 | `parallax` | Compare two folders | Files only on one side and files that differ, e.g. a backup against the original |
| 108 | `manifest` | Project dependencies | Every dependency a project declares: package.json, pyproject, requirements, Cargo, go.mod, composer, Gemfile |
| 109 | `charter` | License detector | Which open source license a project uses, who holds the copyright, and what it asks of you |
| 110 | `memo` | Office document inspector | Macros, remote templates, DDE fields, embedded objects, hidden sheets, tracked changes and author details of Word, Excel and PowerPoint files |
| 111 | `blindfold` | gitignore check | Which rule ignores a path, files that are committed although ignored, and secret-looking files git would still pick up |
| 112 | `agenda` | Calendar file | Events in an .ics calendar file: when, where, repeats and reminders, oldest to newest |
| 113 | `tide` | Line endings and whitespace | CRLF, LF or mixed line endings, BOM, tabs against spaces, trailing spaces and the last newline of a text file |
| 114 | `compass` | Markdown link check | Broken relative links, missing images and dead #anchors in a Markdown file or every .md file in a folder, offline |
| 115 | `cargo` | Torrent file | Name, files, total size, trackers, piece size and info hash (magnet link) of a .torrent, without downloading anything |
| 116 | `rivals` | Env file compare | Which keys a .env is missing or has extra compared to .env.example, empty and placeholder values, values never shown |
| 117 | `spoor` | HAR file | A browser network log (.har): requests per site, slowest and largest, errors, and cookies or tokens it carries |
| 118 | `warrant` | Subresource Integrity | The integrity hash for a .js or .css file, ready to paste into a <script> or <link> tag |
| 119 | `rota` | Project tasks | Every runnable task in a project folder: Makefile targets, npm scripts, just recipes, Taskfile, pyproject and Cargo commands, CI workflows |
| 120 | `typeface` | Font file | Name, style, version, glyph count, variable axes and the embedding licence bits of a TTF, OTF or TTC font |
| 121 | `platter` | ISO image | Label, size, creation date, publisher and boot support (BIOS, UEFI, hybrid USB) of an .iso disc image, without mounting it |
| 122 | `trek` | GPX track | A GPS track (.gpx): distance, climb and descent, duration, moving time, pace and highest point |
| 123 | `rolodex` | Contacts file | A contacts export (.vcf): how many people, which fields they have, entries with no name, and duplicate phones or e-mails |
| 124 | `debris` | Broken links and empty folders | Symlinks that point nowhere and folders with nothing in them |
| 125 | `boulders` | Heaviest files in git history | The biggest files ever committed, even deleted ones that still bloat the clone |
| 126 | `shelf` | E-book details | Title, author, language, chapters, word count, cover and DRM of an EPUB file |
| 127 | `orchards` | Git branches | Every local and remote branch: last commit, author, merged or not, and which are stale |
| 128 | `gallery` | Image folder | Every image in a folder: size, dimensions, format, the heaviest ones and those far bigger than a screen needs |
| 129 | `lectern` | Script check | Shell, Python and other scripts in a folder: shebang, missing interpreter, executable bit, Windows line endings, no set -e |
| 130 | `customs` | Name portability | File names that break on Windows, Samba shares, USB sticks or macOS: forbidden characters, reserved names, case clashes, long paths |
| 131 | `tripwire` | Archive audit | Checks a zip or tar before extracting: path traversal (zip slip), links pointing out, zip bombs, encrypted and setuid entries |
| 133 | `testimony` | Full metadata | Every metadata field of almost any file (photos, PDF, Office, video, audio) with exiftool, or a copy with all of it removed |
| 134 | `reel` | Media details | Duration, codecs, resolution, frame rate, audio channels, languages and chapters of a video or audio file |
| 135 | `scribe` | Text from an image | Reads the text in a screenshot, photo or scan with tesseract OCR |
| 136 | `strata` | Embedded files | Files and signatures hidden inside firmware, images or blobs, by offset, with binwalk |
| 137 | `sentinel` | Certificate file | Subject, issuer, names, expiry and fingerprint of a PEM or DER certificate or a whole chain, with openssl |
| 138 | `oath` | Signature check | Whether a download matches its .sig or .asc signature, and who signed it, with gpg |
| 139 | `hoard` | Archive inspector | Contents of 7z, RAR, TAR, ISO, CAB and other archives without unpacking, with 7-Zip, path tricks flagged |
| 140 | `decibel` | Audio loudness | Integrated loudness (LUFS), range and true peak by EBU R128, how far from streaming targets, and the silent parts, with ffmpeg |
| 141 | `emblem` | PGP key inspector | Who a PGP public key belongs to, its algorithm, size, expiry and fingerprint, without importing it |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 142 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 143 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 144 | `facade` | HTTP headers | Response headers and a security score |
| 145 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 146 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 147 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 148 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 149 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 150 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 151 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 152 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 153 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 154 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |
| 155 | `muzzle` | Defang and refang | Make URLs, IPs and emails unclickable for reports, or restore them |
| 156 | `rinse` | Tracking URL cleaner | Strips tracking parameters and unwraps Google, Facebook and Outlook redirects in a whole text |
| 157 | `postmark` | Email header analyzer | Route, delays, SPF/DKIM/DMARC results and spoofing signs from raw headers |
| 158 | `summons` | Discord invite | Public server info behind an invite: name, members online, channel, expiry |
| 159 | `arcade` | Roblox game | A game's visits, players online, favorites and dates, from a place link or ID |
| 160 | `guild` | Roblox group | A community's members, owner, entry rules and shout |
| 161 | `forge` | GitHub repository | Stars, forks, language, license, last push and latest release |
| 162 | `mailbox` | Email address check | Syntax, whether the domain takes mail, disposable or free provider, role address |
| 163 | `keystone` | DNSSEC check | Whether a domain's DNS answers are signed and validate, with keys, algorithms and the parent's DS record |
| 164 | `doppelganger` | Look-alike domains | Registered domains that differ from yours by a typo, a swapped letter, a look-alike character or another ending, with mail servers flagged |
| 165 | `squatter` | Subdomain takeover | Subdomains whose CNAME points to a deleted cloud service (GitHub Pages, Heroku, S3, Azure...) that someone else could claim |
| 166 | `palisade` | CSP and cookie check | A site's Content-Security-Policy and cookie flags: what would let injected scripts run or cookies leak |
| 167 | `crumb` | Set-Cookie audit | Check Set-Cookie headers offline: Secure, HttpOnly, SameSite, __Host-/__Secure- prefix rules, Domain scope and lifetime |
| 168 | `mailroom` | Mail transport security | MTA-STS policy, TLS reporting and BIMI logo: does mail to this domain have to arrive encrypted |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 169 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 170 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 171 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 172 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 173 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 174 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 175 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 176 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 177 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 178 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 179 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 180 | `maker` | MAC vendor | Which company made a network card, from its MAC address |
| 181 | `atlas` | IP location | Approximate country, city, time zone and network of an IP address (empty: your own) |
| 182 | `stopwatch` | HTTP timing | Where the time goes: DNS, connect, TLS, first byte and download |
| 183 | `sediment` | Packet capture summary | Protocols, top conversations, DNS lookups, web hosts and TLS names in a .pcap file, with tshark |
| 184 | `pillory` | IP blocklists | Whether an IP (your mail server, your home IP) is on spam blocklists (DNSBL), is a Tor exit or in Spamhaus DROP |
| 185 | `hexad` | IPv6 inspector | Full and short form, type and scope, reverse DNS name, and the MAC or IPv4 address hidden inside |
| 186 | `doublet` | ARP conflict check | One hardware address answering for several IPs, above all the router's: the sign of ARP spoofing (a man in the middle) or an IP conflict |
| 187 | `switchboard` | DNS setup | Which DNS servers this machine really asks, who runs them, and whether the lookups are encrypted |
| 188 | `berth` | Port lookup | What runs on a port number, or which port a service uses, and whether it is risky to expose, offline |
| 189 | `conduit` | WireGuard config check | Peers, allowed IPs, full or split tunnel, overlapping routes, keepalive and DNS of a wg0.conf, keys never shown |
| 190 | `quarry` | Docker Compose audit | Risky settings in a docker-compose.yml: privileged, docker.sock, ports open on every interface, host network, :latest, passwords in plain text |
| 191 | `hull` | Dockerfile audit | Risky lines in a Dockerfile: root user, unpinned base images, curl | sh, secrets in ENV/ARG, ADD from a URL, COPY . without .dockerignore |
| 192 | `tiler` | IP range to CIDR | Turn ranges like 10.0.0.5-10.0.0.20 into the fewest CIDR blocks, and merge a list of networks |
| 193 | `rampart` | nginx audit | Risky settings in an nginx config: old TLS, directory listing, the alias off-by-slash, missing security headers, version banner |
| 194 | `interpreter` | curl to code | Turn a curl command (copied from the browser's network tab) into Python requests and JavaScript fetch code |
| 195 | `footfall` | Web server access log | An nginx, Apache or Caddy access log in combined format: top visitors, pages, status codes, busiest hours, bots and scanners probing for weak spots |
| 196 | `drift` | Clock drift | How far this machine's clock is from a time server (NTP), with delay and stratum |
| 197 | `racetrack` | DNS resolver race | Which DNS resolver answers fastest from here: your own, Cloudflare, Google, Quad9 and others |
| 198 | `girth` | MTU calculator | What fits through stacked tunnels and links: inner MTU and TCP MSS after PPPoE, WireGuard, IPsec, VXLAN and others |
| 199 | `reservoir` | Bandwidth-delay | How big a TCP window a link needs, what one connection can reach at this latency, and what packet loss costs |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 200 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 201 | `percent` | URL encoding | Percent-encode and decode |
| 202 | `hex` | Hex | Text to hex and back |
| 203 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 204 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 205 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 206 | `entities` | HTML entities | < > & " and back |
| 207 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 208 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |
| 209 | `spectrum` | Base32, Base85, Ascii85 | Encode or decode the other base encodings |
| 210 | `quoted` | Quoted-printable | Quoted-printable and MIME encoded words (=?UTF-8?B?…?=) from e-mails, both ways |
| 211 | `codex` | Classic ciphers | Atbash, ROT47, Vigenère and XOR both ways, plus single-byte XOR solving for puzzles and CTFs |
| 212 | `unravel` | Script unraveller | Peels Base64, gzip, hex, char codes and PowerShell -EncodedCommand off a suspicious script, layer by layer, and lists the URLs and IPs inside |
| 213 | `cairn` | Base58 | Base58 and Base58Check as used by Bitcoin addresses, IPFS hashes and Solana keys, with the checksum verified |
| 214 | `loom` | Protobuf decoder | Read a Protocol Buffers message without its .proto schema: field numbers, numbers, text and nested messages |
| 215 | `ripple` | Checksums | CRC-8, CRC-16 (Modbus, XMODEM, CCITT), CRC-32, CRC-32C, Adler-32, Fletcher and XOR of text or hex bytes, for firmware and serial protocols |
| 216 | `rune` | CBOR decoder | Read a CBOR item (IoT, WebAuthn, COSE) from hex or Base64 as JSON, with tags and byte strings shown |
| 217 | `prism` | ANSI escape codes | Explain or strip the color and cursor codes in terminal output, logs and prompts (\x1b[31m, \e[0m, ^[[1m) |
| 218 | `capsule` | Data URI | Decode a data: URI (type, size, what is inside) or turn a small file into one for HTML or CSS |
| 219 | `bellows` | Decompress blob | Unpack a gzip, zlib, raw deflate, bzip2 or xz blob pasted as base64 or hex (SAML requests, logs, cookies) |
| 220 | `pellet` | MessagePack decoder | Read MessagePack (Redis, Fluentd, game saves, RPC) from hex or Base64 as JSON, with binary, ext types and timestamps shown |
| 221 | `mantissa` | Floating point bits | How a number is stored as a 32- and 64-bit float: sign, exponent, mantissa, hex, and the rounding error |
| 222 | `relic` | uuencode | The old Unix-to-Unix encoding of mail and Usenet attachments, with its begin/end lines |
| 223 | `quill` | Base45 | RFC 9285 Base45, the encoding inside EU health certificate and other QR payloads |
| 224 | `seedbed` | Bencode | BitTorrent's bencoding (also in DHT and tracker replies) decoded into readable JSON, binary strings shown by length |
| 225 | `helix` | Bech32 | Decodes and encodes Bech32 and Bech32m strings: Bitcoin SegWit and Taproot addresses, Nostr npub/note keys, Cosmos and Lightning prefixes |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 132 | `silhouette` | Env example | Turns a .env into a .env.example: same keys, comments and order, secret values removed |
| 226 | `key` | Password generator | Cryptographically strong passwords |
| 227 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 228 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 229 | `token` | Random token | For API keys, secrets, salts |
| 230 | `code` | QR code | A QR code in the terminal, also saved as PNG |
| 231 | `crest` | Favicon set | favicon.ico (16, 32, 48), apple-touch-icon and 192/512 px PNGs from one image, with the HTML to paste |
| 232 | `beacon` | Wi-Fi QR code | Guests join your network by scanning, no typing (nothing is saved to disk) |
| 233 | `time` | Timestamp | Unix time and dates both ways, empty for now |
| 234 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 235 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 236 | `dice` | Dice and random numbers | Roll dice like 3d6+2, or pick numbers in a range |
| 237 | `audit` | IBAN and card number check | Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit |
| 238 | `extras` | Test data | Made-up people and orders as JSON, CSV or SQL for testing; e-mails use example.com, phones are fictional |
| 239 | `mimic` | MAC address maker | Random locally administered MAC addresses in every notation, optionally keeping a vendor prefix |
| 240 | `sigil` | ULID and NanoID | Time-sortable ULIDs and short URL-safe NanoIDs, or read the time out of an existing ULID |
| 241 | `kiln` | Self-signed certificate | A certificate and key for a home server or test site (names and IPs in SAN), with openssl; the key is saved with owner-only access |
| 242 | `foundry` | systemd service | A .service file for a command, with restart rules and optional sandboxing, plus the commands to enable it |
| 243 | `porter` | Reverse proxy config | A Caddy or nginx block that puts a local service behind your domain, with HTTPS, WebSockets and sane headers |
| 244 | `plumb` | EditorConfig | An .editorconfig so every editor uses the same indentation, line endings and final newline in a project |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 245 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 246 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 247 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 248 | `crowd` | Top processes | What uses your CPU and memory right now |
| 249 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 250 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 251 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 252 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 253 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |
| 254 | `keyring` | SSH key audit | Your SSH keys: type, strength, passphrase, file permissions and authorized_keys |
| 255 | `terrain` | Disks | Every mounted disk: size, used, free and a warning when one is nearly full |
| 256 | `armory` | Outside programs | Which outside programs the security and media tools use (nmap, trivy, exiftool...), and installs the missing ones |
| 257 | `airwaves` | Wi-Fi around you | Nearby Wi-Fi networks with signal, channel and security; open and outdated ones flagged |
| 258 | `tether` | USB devices | Everything plugged in over USB: maker, product, speed and the driver it uses |
| 259 | `casualties` | Failed services | systemd services that crashed or failed to start, and this boot's error messages |
| 260 | `dawn` | Boot time | How long the last boot took (firmware, loader, kernel, userspace) and the slowest services, with systemd-analyze |
| 261 | `almanac` | Scheduled jobs | Everything that runs on a timer: cron tables and systemd timers, with jobs that download, hide or run from temp folders flagged |
| 262 | `anchor` | Mounted file systems | Every mounted disk, network share and tmpfs with read-only, noexec and nosuid flags, how full it is, and failed mounts |
| 263 | `grievances` | Error log summary | Errors in the systemd journal grouped by service: how many, how bad, and the last message (this boot, the previous one or 24 hours) |
| 264 | `furnace` | Graphics cards | Every GPU with its driver, load, memory, temperature, power and connected screens, plus which programs use NVIDIA memory |
| 265 | `ballast` | Swap and zram | Swap devices and files, zram compression, swappiness, and which programs have memory pushed out to swap |
| 266 | `phantoms` | Deleted but open files | Files that were deleted but a running program still holds open: their disk space only comes back when that program closes them |
| 267 | `visitors` | Login history | Who logged in to this machine, from where and when, reboots and crashes, from the login records (Linux) |
| 268 | `newcomers` | Package history | What was installed, upgraded and removed lately, from the pacman or dpkg log (Linux) |
| 269 | `cogs` | Kernel modules | Loaded Linux kernel modules: memory, who uses them, out-of-tree and unsigned ones, unused ones |
| 270 | `keyholes` | Open files | Which processes hold the most open files and sockets, against their own limit and the system-wide one |
| 271 | `limbo` | Stuck processes | Zombie processes nobody collected and processes stuck waiting on disk or network (state D), with their parents |

### flipper

| # | codename | tool | what it does |
|---|---|---|---|
| 272 | `dolphin` | Flipper status | Firmware, hardware, battery and SD card of a Flipper Zero on USB |
| 273 | `burrow` | Flipper files | Browse the Flipper's SD card: folders and files with sizes |
| 274 | `stash` | Flipper backup | Copies a Flipper folder to this computer and checks every file with MD5 |
| 275 | `hatchery` | Flipper apps | Installed apps (.fap) by category, with sizes |
| 276 | `whisper` | Flipper log | Records what the Flipper logs for a few seconds, for chasing app or radio problems |
| 277 | `parcel` | Flipper upload | Sends a file from this computer to the Flipper and verifies it with MD5 |
| 278 | `scroll` | Flipper file reader | Explains .sub, .ir, .nfc, .rfid and .ibtn files, local or on the Flipper |
| 279 | `relay` | Flipper signal file | Read a saved .sub, .ir, .rfid, .nfc or .ibtn file on this computer: frequency, protocol, buttons, card type, no Flipper needed |

### Flipper Zero

Plug the Flipper in over USB (unlocked, no app running, qFlipper closed) and the flipper tools find it on their own; the port field is only for when you have more than one. They talk to the Flipper's own command line, so any firmware works (official, Momentum, Unleashed). Backups and uploads are checked file by file with MD5. The default backup mode keeps one mirror folder and only downloads new and changed files. USB moves about 130 KB/s, so a backup over 500 MB stops with an estimate instead of running for hours: use a card reader for the whole SD card. On Linux the serial port needs your user in the `uucp` (Arch) or `dialout` (Debian, Ubuntu) group. Nothing here transmits radio, infrared or BadUSB: ego reads, backs up and explains your files.

### security

| # | codename | tool | what it does |
|---|---|---|---|
| 280 | `sonar` | Port and service scan | Open ports, services and versions with nmap, read from its XML output |
| 281 | `temper` | TLS audit | Protocols, ciphers, certificate and known TLS weaknesses of a server, graded with testssl.sh |
| 282 | `cipher` | TLS ciphers | Quick list of protocols and ciphers a server accepts, weak ones marked, with sslscan |
| 283 | `handshake` | SSH audit | Key exchange, host keys, ciphers and MACs of an SSH server with what to remove, via ssh-audit |
| 284 | `sweep` | Vulnerability templates | Known vulnerabilities, exposures and misconfigurations of a website with nuclei templates (no DoS, fuzzing or brute force) |
| 285 | `probe` | Web server check | Outdated server software, risky files and missing hardening on a web server, with nikto (DoS tests off) |
| 286 | `tunnel` | Hidden paths | Forgotten files and folders on your website (backups, .git, admin panels) with ffuf |
| 287 | `badge` | Web technologies | Server, framework, CMS, libraries and their versions behind a website, with whatweb |
| 288 | `shield` | Firewall detection | Whether a website sits behind a web application firewall or CDN, and which one |
| 289 | `triage` | Vulnerable dependencies | Known CVEs in a project's dependencies, plus leaked secrets and risky Dockerfile or Terraform settings, with trivy |
| 290 | `informant` | Secrets in git history | Passwords, keys and tokens ever committed to a repository, even if deleted since, with gitleaks (values redacted) |
| 291 | `inspection` | Hardening audit | How well this Linux machine is hardened: warnings, suggestions and a score, with Lynis |
| 292 | `omen` | YARA scan | Match files against YARA rules, e.g. malware signatures you downloaded or wrote |
| 293 | `armor` | Binary hardening | Which exploit mitigations a program was built with: RELRO, canary, NX, PIE, FORTIFY, CFI |
| 294 | `bulwark` | Kernel hardening | Kernel and network settings (sysctl), lockdown and Secure Boot of this Linux machine, with the lines to fix them |
| 295 | `elevator` | SUID audit | Programs that run with root or group rights (SUID/SGID): unusual ones and known escape hatches flagged |
| 296 | `cellar` | Shared folders | Windows and Samba shares a server offers to anyone without a password, and which ones can be read |
| 297 | `chatter` | SNMP exposure | Whether a router, printer or NAS answers SNMP with a community string, and what it tells |
| 298 | `droid` | Android app inspector | Package, version, permissions, debuggable and backup flags, packers and obfuscators of an APK; deep mode also finds secrets and URLs |
| 299 | `bulletin` | CVE details | What a CVE is, how severe, whether it is exploited in the wild (CISA KEV) and how likely (EPSS) |
| 300 | `oracle` | Package vulnerabilities | Known vulnerabilities of one package version from OSV.dev (PyPI, npm, crates.io, Go, Maven and more) |
| 301 | `breach` | Leaked password check | Whether a password appears in known data breaches (Have I Been Pwned); only 5 characters of its SHA-1 hash leave this computer |
| 302 | `antidote` | Virus scan | Scans a file or folder for known malware with ClamAV; nothing is uploaded anywhere |
| 303 | `pulpit` | WordPress check | WordPress version, theme, plugins, exposed backups and readme files of your site, with WPScan (passive, no user enumeration) |
| 304 | `harbor` | Container audit | Running containers that are privileged, run as root, use the host network, mount the Docker socket or publish ports to everyone |
| 305 | `gatehouse` | SSH server settings | The SSH server settings of this machine (or a pasted sshd_config) against a hardened baseline |
| 306 | `advisory` | Vulnerable packages | Installed system packages with known vulnerabilities and whether an update fixes them (arch-audit or debsecan) |
| 307 | `roster` | Local accounts | Who can log in to this machine: root-equivalent users, accounts without a password, admin group members and odd home folders |
| 308 | `loose` | World-writable files | Files and folders any user can change: writable configs, scripts and folders without the sticky bit are how others plant code |
| 309 | `signpost` | Hosts file | Entries in the hosts file that send well-known sites (updates, banks, antivirus) somewhere else |
| 310 | `bastion` | Boot and kernel trust | Secure Boot, kernel lockdown, module signature enforcement and why the kernel is tainted (unsigned or out-of-tree drivers) |
| 311 | `fortress` | Service sandboxing | How exposed each systemd service is (0 = locked down, 10 = full access), from systemd-analyze security, worst first |
| 312 | `passport` | SSH client settings | Your ~/.ssh/config: hosts, agent and X11 forwarding, disabled host key checks, weak ciphers and key file permissions |
| 313 | `guestbook` | Known SSH hosts | Your ~/.ssh/known_hosts: every server key with its fingerprint, weak or short keys, hosts with conflicting keys, unhashed names |
| 314 | `turnstile` | htpasswd audit | Which hash each user in an .htpasswd file uses (bcrypt, apr1, SHA, DES, plain text) and which ones to redo |
| 315 | `doorbell` | SSH host key check | Fetch a server's SSH host keys with ssh-keyscan and compare them with your known_hosts: same, new or CHANGED |
| 316 | `warden` | sudo rules audit | Who may run what as root in sudoers: NOPASSWD, ALL, commands that open a shell, wildcards, LD_PRELOAD and other risky defaults |
| 317 | `veneer` | SVG audit | Find what makes an SVG unsafe to upload or inline: scripts, event handlers, javascript: links, XML entities, foreignObject and remote loads |
| 318 | `echoes` | Password reuse in an export | Which passwords repeat across sites in a password manager CSV export (Bitwarden, Firefox, Chrome, KeePassXC). Nothing is saved |
| 319 | `fissures` | CPU vulnerabilities | Spectre, Meltdown, MDS, Retbleed and the rest: what the kernel says about this processor, mitigations, SMT and microcode |

The scanners in this category only run after you confirm that the target is yours or that you have written permission to test it. Targets are checked before they reach the scanner (one host or a network up to /24, no option injection), DoS, fuzzing, brute force and default-login templates are switched off, and request rates are kept low. The local tools (trivy, gitleaks, Lynis, YARA, checksec, kernel hardening, SUID audit, Android app inspector) look at your own projects, apps and machine. The lookups (CVE details, package vulnerabilities, leaked password check) only read public databases; the password check sends nothing but the first 5 characters of the password's SHA-1 hash.

## Plugins

A tool can also be a program in any language: a folder in `~/ego/plugins/` with an `ego-plugin.json` that names the command, the category and the form fields. ego passes the values as JSON on stdin and as `EGO_<FIELD>` environment variables, and shows what the program prints. [plugins/](plugins/) has the format and three examples in Ruby, Rust and shell; `ego --plugins` shows what loaded.

To try a plugin you have not written yourself, start ego with `ego --sandbox` (Linux, needs bubblewrap: `ego install bwrap`). ego then runs with an empty home folder, no network and a read-only system; plugins are mounted read-only, and results and settings live in a temporary folder that is deleted on exit. It works with `ego --sandbox run <tool> ...` too. Network tools fail inside it, by design.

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
