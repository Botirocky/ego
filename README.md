# ego

A terminal workshop for looking into your own files, data, domains, network and security. 539 tools in one searchable place, each with a codename, a form and a saved result.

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

    pip install ego-tui       # or: pipx install ego-tui / uv tool install ego-tui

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
| 13 | `clockwork` | Cron explainer | The next run times of a cron expression |
| 14 | `outline` | JSON structure | The shape and types of a JSON document at a glance |
| 15 | `markdown` | CSV → Markdown table | Paste-ready table for a README or a note |
| 16 | `permit` | Permission calculator | Octal and rwx permissions both ways, with what each class may do |
| 17 | `scale` | Size converter | A size in every unit, decimal (kB) and binary (KiB) |
| 18 | `dossier` | INI and .env viewer | Sections and keys of an INI or .env file, values masked when they look secret |
| 19 | `flake` | Snowflake decoder | When a Discord, X or Instagram ID was created, and what else is packed into it |
| 20 | `verdict` | HTTP status codes | What a status code means and whose fault it is, or search them by name |
| 21 | `disguise` | User-Agent parser | Browser, version, system and device behind a User-Agent string, bots included |
| 22 | `sheet` | Markdown table → CSV | A table from a README or a note as CSV, | escapes handled |
| 23 | `ladder` | Version compare | Sort versions the semantic-versioning way, check them against a range like ^1.2 or >=2 <3, and see the next bumps |
| 24 | `lattice` | Bit calculator | AND, OR, XOR, NOT and shifts of two numbers with every bit shown, which bits are set, for registers and flags |
| 25 | `beads` | JSON Lines | A .jsonl / NDJSON log or export: records, broken lines, every key with how often it appears and its types |
| 26 | `sift` | Flatten JSON | Turn nested JSON into flat dotted keys (a.b.0.c = value) so you can grep it, diff it or load it into a spreadsheet |
| 27 | `ampersand` | URL query string | Break a URL or query string into its parameters, decoded, and flag repeated keys and array-style names — for picking apart web requests |
| 28 | `braid` | Merge JSON | Deep-merge two JSON objects: the second overrides the first, nested objects are combined key by key |
| 29 | `cull` | Pick CSV columns | Keep only the columns you name from a CSV, in the order you give, by header name or by number — trim a wide export down fast |
| 30 | `quotemark` | JSON string escape | Escape a chunk of text so it can sit inside a JSON string (quotes, newlines, control characters), or unescape one back to plain text |
| 31 | `comma` | Format a number | Show a number several ways at once — with thousands separators, in scientific notation, as hex, and as a human-readable byte size |
| 32 | `venn` | Compare two lists | Set operations on two lists of lines — what they share, what only one has — handy for diffing wordlists, IPs or IDs |
| 33 | `grid` | Align into a table | Turn CSV or tab-separated rows into a clean, column-aligned text table |
| 34 | `tidyjson` | Sort JSON keys | Rewrite a JSON document with every object's keys in alphabetical order — so two versions line up and diff cleanly |
| 35 | `runes` | ASCII reference | The printable ASCII characters with their decimal, hex and octal codes — a quick lookup table |
| 36 | `herald` | MIME type lookup | Look up the MIME type for a file extension, or the extensions for a MIME type — the content types servers send and browsers read |
| 37 | `summation` | Number statistics | Summary statistics for a list of numbers — count, sum, min, max, mean, median and standard deviation |
| 38 | `tally6` | Value histogram | Count how often each line appears and draw a bar chart of the counts — see the distribution of a log column or a word list at a glance |
| 39 | `pivot2` | Transpose a table | Swap the rows and columns of a CSV — turn a wide table tall or a tall one wide |
| 40 | `lottery` | Random sample of lines | Pick a random handful of lines from a big list — a quick representative peek without reading the whole thing |
| 41 | `mercury` | Temperature convert | Convert a temperature between Celsius, Fahrenheit, Kelvin and Rankine |
| 42 | `heap` | Data size convert | Convert a data size between bytes, KB/MB/GB (decimal) and KiB/MiB/GiB (binary) |
| 43 | `protractor` | Angle convert | Convert an angle between degrees, radians and gradians |
| 44 | `colosseum` | Roman numerals | Convert between an integer (1 to 3999) and Roman numerals |
| 45 | `divisor` | GCD and LCM | Greatest common divisor and least common multiple of a list of whole numbers |
| 46 | `factory` | Prime factors | Factorize a whole number into its prime factors |
| 47 | `swing` | Percent change | Percentage change from an old value to a new value |
| 48 | `fraction` | Simplify a ratio | Reduce a ratio or fraction to lowest terms |
| 49 | `snowball` | Compound interest | Grow a principal at a yearly rate compounded N times a year for some years |
| 50 | `metric` | SI prefix convert | Convert a quantity between SI prefixes (nano, micro, milli, kilo, mega, giga...) |
| 51 | `mileage` | Fuel economy | Convert fuel economy between L/100km, miles per US gallon and km/L |
| 52 | `physique` | Body mass index | Body mass index from height and weight, with the WHO category |
| 53 | `gratuity` | Tip and split | Add a tip to a bill and split it between people |
| 54 | `interval` | Days between dates | Whole days between two ISO dates (YYYY-MM-DD), and the span in weeks |
| 55 | `daybook` | Day of the week | The weekday of an ISO date (YYYY-MM-DD), plus the ISO week number |
| 56 | `parabola` | Solve a quadratic | Solve a·x² + b·x + c = 0 for real or complex roots |
| 57 | `exponent` | Scientific notation | Show a number in scientific and engineering notation |
| 58 | `palette` | Blend two colors | Mix two hex colors at a given percentage and show the result |
| 59 | `quartile` | Percentiles | Percentiles of a list of numbers (linear interpolation, like Excel PERCENTILE.INC), plus the interquartile range and outliers |
| 60 | `glide` | Moving average | Simple and exponential moving average of a number series, to smooth noisy measurements |
| 61 | `candles` | Exact age | Exact age in years, months and days, days lived, the weekday of birth and days until the next birthday |
| 62 | `hourhand` | Add time | Add or subtract a duration like '3d 4h 30m' or '-90m' to a date and time |
| 63 | `lodestone` | Matrix math | Determinant, inverse and rank of a matrix with exact fractions — one row per line |
| 64 | `reconcile` | CSV diff | Compare two versions of a table by a key column: added, removed and changed rows, cell by cell |
| 65 | `unfurl` | XML → JSON | An XML document as JSON: attributes as @name, text as #text, repeated tags as lists |
| 66 | `chassis` | VIN decoder | A 17-character vehicle identification number: check digit, region, manufacturer code, model year, serial |
| 67 | `handset` | IMEI check | A phone's IMEI or IMEISV: Luhn check digit, TAC (model code), serial; a 14-digit body gets its check digit |
| 68 | `clearing` | BIC / SWIFT code | Split a BIC (SWIFT code) into bank, country, location and branch, and check its shape |
| 69 | `fortnight` | ISO week | ISO 8601 week of a date, or the dates of a week (2026-W52); also day of year and weeks in that year |
| 70 | `pathfinder` | JSONPath query | Pick values out of JSON with a path: $.a.b, [0], [-1], [*], .*, ..key (recursive), ['quoted key'] |

### text

| # | codename | tool | what it does |
|---|---|---|---|
| 71 | `sieve` | Regex tester | Every match with its groups and position |
| 72 | `shape` | Case converter | camelCase, snake_case, kebab-case, Title Case and more at once |
| 73 | `measure` | Text statistics | Characters, words, lines, reading time, most used words |
| 74 | `bits` | Text to binary | Text as bits and back |
| 75 | `escape` | String escaping | As a JSON, Python, shell, regex and HTML string |
| 76 | `order` | Sort lines | Alphabetical, natural, numeric, by length, reversed or shuffled |
| 77 | `swap` | Find and replace | Plain or regex replace with a count of changes |
| 78 | `ghost` | Hidden characters | Zero-width, bidi, tag and look-alike characters hiding in text, with a cleaned copy (Trojan Source, ASCII smuggling, homoglyphs) |
| 79 | `harvest` | Word frequency | The most used words in a text with counts and share, common filler words skipped if you like |
| 80 | `trawl` | Extract indicators | Pull every URL, e-mail, IP, MAC, hash, CVE and domain out of a log or report, defanged ones too |
| 81 | `pulp` | HTML to text | Readable text from HTML: scripts and styles dropped, headings and lists kept, links listed at the end |
| 82 | `blackout` | Redact | Hide e-mails, IPs, MACs, phone numbers, IBANs, card numbers, tokens, passwords and home folders before sharing a log |
| 83 | `sifter` | Build a wordlist | Pull a clean, de-duplicated word list out of pasted text (a page, a doc, a profile) for fuzzing or password guessing on targets you are authorized to test |
| 84 | `abacus` | Letter frequency | Count how often each letter appears and compare it to English — the first step in breaking a substitution or Caesar cipher |
| 85 | `aliases` | Username candidates | Turn full names into the usual username and email formats (jdoe, john.doe, doej, j.doe) for testing logins you are authorized to test |
| 86 | `chameleon` | Change case style | Convert an identifier or phrase between the naming styles — snake_case, camelCase, PascalCase, kebab-case, CONSTANT_CASE and Title Case |
| 87 | `tidy` | Clean up whitespace | Tidy whitespace: strip trailing spaces, collapse repeated blank lines, and convert tabs to spaces (or back) |
| 88 | `launder` | Remove ANSI codes | Strip the ANSI escape codes (colours, cursor moves) out of captured terminal output so it is plain, readable text |
| 89 | `flip` | Reverse text | Reverse text by characters, by words or by lines |
| 90 | `gleaner` | Pull out numbers | Extract every number from a block of text — list them and show the count and total |
| 91 | `fold` | Wrap text | Reflow text to a fixed line width — for commit messages, comments or emails that need hard wrapping |
| 92 | `rungs` | Natural sort | Sort lines the way a human expects — item2 before item10 — by reading the numbers inside them as numbers |
| 93 | `capitalize` | Title case | Capitalize a heading properly — small words like 'of' and 'the' stay lowercase unless first or last |
| 94 | `filler` | Lorem ipsum | Generate placeholder lorem-ipsum words for mockups |
| 95 | `oink` | Pig Latin | Translate English text into Pig Latin |
| 96 | `initials` | Make an acronym | Build an acronym from the first letter of each significant word in a phrase |
| 97 | `margin` | Indent or dedent | Add or remove a fixed number of leading spaces on every line |
| 98 | `gutter` | Number lines | Prefix each line with its line number, right-aligned |
| 99 | `lexicon` | Distinct words | List the distinct words in a text, sorted, with a total count |
| 100 | `parrot` | Repeat text | Repeat a piece of text a number of times, one per line or joined |
| 101 | `haxor` | Leetspeak | Convert text to and from basic leetspeak (a→4, e→3, o→0, …) |
| 102 | `ellipsis` | Truncate text | Cut text to a maximum length, adding an ellipsis, without breaking the last word |
| 103 | `groom` | Tidy whitespace | Strip trailing whitespace from every line and collapse runs of blank lines into one |
| 104 | `marquee` | Center lines | Center each line within a fixed width |
| 105 | `period` | Sentence case | Lowercase the text and capitalize the first letter of each sentence |
| 106 | `penman` | Markdown quote | Prefix every line with '> ' to make a Markdown block quote |
| 107 | `jumble` | Anagram check | Tell whether two phrases are anagrams, ignoring case, spaces and accents, and show the leftover letters |
| 108 | `mirrorwise` | Palindrome check | Check whether text reads the same backwards (letters and digits only) and find the longest palindrome inside it |
| 109 | `cleaver` | Split into chunks | Split text into numbered pieces that fit a length limit, breaking at word boundaries — for posts, SMS or chat limits |
| 110 | `smelter` | Unicode normalization | Show the NFC, NFD, NFKC and NFKD forms of text, their lengths, and whether they differ from the input |
| 111 | `winnow` | Filter lines | Keep or drop lines that contain a word or match a regex — grep without a terminal |
| 112 | `telegram` | SMS length | How many SMS segments a message needs — GSM-7 or UCS-2, and which characters forced the expensive encoding |
| 113 | `storey` | Number headings | Add (or renumber) 1. / 1.1. / 1.1.1. section numbers to Markdown headings, skipping code blocks |

### file

| # | codename | tool | what it does |
|---|---|---|---|
| 114 | `autopsy` | File details | Size, permissions, times, and the real type from its bytes |
| 115 | `imprint` | File hash | MD5, SHA-1, SHA-256, SHA-512 and BLAKE2b at once |
| 116 | `develop` | EXIF reader | Image metadata: camera, time, settings, GPS location |
| 117 | `veil` | EXIF strip | A copy without metadata next to the image (-clean) |
| 118 | `pages` | PDF inspector | Metadata, pages, encryption, active content (JavaScript, launch) |
| 119 | `crate` | ZIP inspector | Contents without extracting: ratio, encryption, dangerous paths |
| 120 | `noise` | Entropy | How random the content is: encryption, compression, hidden data |
| 121 | `raw` | Hexdump | Bytes as hex and text |
| 122 | `twins` | Duplicate files | Byte-identical files in a folder and its subfolders |
| 123 | `threads` | Strings | Readable text, URLs, IPs and emails pulled out of a binary |
| 124 | `skeleton` | Binary anatomy | ELF and PE headers: architecture, hardening (PIE, NX, ASLR), sections with entropy |
| 125 | `match` | Compare two files | Are they identical, and if not, where they first differ |
| 126 | `weight` | Folder size | The biggest files and subfolders, to see where the space goes |
| 127 | `trail` | Recently changed files | What changed in a folder in the last hours |
| 128 | `census` | File census | File types in a folder, and files whose extension lies about their content |
| 129 | `verify` | Verify a download | Does the file match the checksum the publisher gave you |
| 130 | `tongue` | Text file encoding | Encoding, BOM, line endings, tabs or spaces, trailing whitespace |
| 131 | `chronicle` | Git repository summary | Branch, remotes, commit count, top authors, recent commits and uncommitted work |
| 132 | `decipher` | QR and barcode reader | Reads every QR code and barcode in an image (EAN, Code 128, Data Matrix, PDF417…) |
| 133 | `vault` | SQLite inspector | Tables, row counts, columns and settings of a SQLite database, opened read-only |
| 134 | `parallax` | Compare two folders | Files only on one side and files that differ, e.g. a backup against the original |
| 135 | `manifest` | Project dependencies | Every dependency a project declares: package.json, pyproject, requirements, Cargo, go.mod, composer, Gemfile |
| 136 | `memo` | Office document inspector | Macros, remote templates, DDE fields, embedded objects, hidden sheets, tracked changes and author details of Word, Excel and PowerPoint files |
| 137 | `cargo` | Torrent file | Name, files, total size, trackers, piece size and info hash (magnet link) of a .torrent, without downloading anything |
| 138 | `rivals` | Env file compare | Which keys a .env is missing or has extra compared to .env.example, empty and placeholder values, values never shown |
| 139 | `spoor` | HAR file | A browser network log (.har): requests per site, slowest and largest, errors, and cookies or tokens it carries |
| 140 | `warrant` | Subresource Integrity | The integrity hash for a .js or .css file, ready to paste into a <script> or <link> tag |
| 141 | `platter` | ISO image | Label, size, creation date, publisher and boot support (BIOS, UEFI, hybrid USB) of an .iso disc image, without mounting it |
| 142 | `debris` | Broken links and empty folders | Symlinks that point nowhere and folders with nothing in them |
| 143 | `boulders` | Heaviest files in git history | The biggest files ever committed, even deleted ones that still bloat the clone |
| 144 | `lectern` | Script check | Shell, Python and other scripts in a folder: shebang, missing interpreter, executable bit, Windows line endings, no set -e |
| 145 | `tripwire` | Archive audit | Checks a zip or tar before extracting: path traversal (zip slip), links pointing out, zip bombs, encrypted and setuid entries |
| 147 | `dredge` | Carve embedded files | Scan a file for other files hidden or appended inside it by their magic headers — a pure-Python binwalk for when a download looks too big or odd |
| 148 | `undertone` | LSB steganography | Pull the least-significant bits out of an image's pixels and show any hidden text — the most common way data is smuggled in pictures (CTFs, exfiltration) |
| 149 | `augur` | True file type | Identify what a file really is from its magic bytes on disk, and warn when that disagrees with its extension — the trick behind disguised uploads |
| 150 | `postmortem` | Email (.eml) analysis | Open a saved .eml message: the headers, the Received hop chain, SPF/DKIM/DMARC results, and every attachment with its SHA-256 and the links in the body |
| 151 | `quorum` | Hash a folder | SHA-256 every file in a folder to make a manifest you can keep and compare later — a baseline for spotting tampering |
| 152 | `tendril` | Symlink audit | List the symbolic links in a folder and flag the ones that escape it or point at sensitive system paths — a common trick for breaking out of a directory |
| 153 | `archivist` | SQLite overview | List the tables in a SQLite database with their row counts and columns — a quick map of an app database, a browser profile or a messaging store |
| 154 | `horology` | File timestamps | The modified, accessed and changed times of a file, and a flag for timestamps in the future or out of order — a sign of tampering (timestomping) |
| 155 | `strongbox` | File to Base64 | Base64-encode a whole file, and build a data: URI for it — for embedding an image in HTML/CSS or moving a small file as text |
| 156 | `colophon` | Office document metadata | Pull the hidden metadata out of a Word, Excel or PowerPoint file — author, last editor, company, and the create and edit times stored inside the .docx/.xlsx/.pptx |
| 157 | `ruler` | Line and word count | Count the lines, words, characters and bytes in a text file, and the longest line |
| 158 | `peek` | First or last lines | Show the first or last N lines of a text file |
| 159 | `ferret` | Search in a file | Find a regular expression in a text file and show the matching lines with their numbers |
| 160 | `titan` | Largest files | List the biggest files under a folder, recursively |
| 161 | `void` | Empty files and folders | Find zero-byte files and empty directories under a folder |
| 162 | `doppel` | Same name, different folders | Find files that share a name across different folders — a common source of confusion |
| 163 | `breadcrumb` | Break down a path | Split a file path into its folder, name, stem, extensions and components — no disk access |
| 164 | `stencil` | Test a glob pattern | Check whether a path matches a shell glob pattern (e.g. **/*.py) — no disk access |
| 165 | `branches` | Folder tree | Draw an ASCII tree of a folder down to a given depth |
| 166 | `preface` | Read frontmatter | Extract the YAML (---) or TOML (+++) frontmatter block from the top of a Markdown file |
| 167 | `overflow` | Overly long lines | List the lines in a file longer than a width limit — a quick lint for style rules |
| 168 | `plumbline` | Detect indentation | Work out whether a source file uses tabs or spaces, and the common indent width |
| 169 | `notarize` | Verify checksum list | Check every file listed in a SHA256SUMS / MD5SUMS / BSD-style checksum file next to it — OK, FAILED or missing |
| 170 | `quartermaster` | requirements.txt audit | Find unpinned, duplicated, URL/git and editable packages and risky extra index URLs in a pip requirements file |
| 171 | `steward` | package.json audit | Install-time scripts, curl-pipe-shell scripts and loose, URL or git dependencies in a Node package.json |
| 172 | `testimony` | Full metadata | Every metadata field of almost any file (photos, PDF, Office, video, audio) with exiftool, or a copy with all of it removed |
| 173 | `reel` | Media details | Duration, codecs, resolution, frame rate, audio channels, languages and chapters of a video or audio file |
| 174 | `scribe` | Text from an image | Reads the text in a screenshot, photo or scan with tesseract OCR |
| 175 | `strata` | Embedded files | Files and signatures hidden inside firmware, images or blobs, by offset, with binwalk |
| 176 | `sentinel` | Certificate file | Subject, issuer, names, expiry and fingerprint of a PEM or DER certificate or a whole chain, with openssl |
| 177 | `oath` | Signature check | Whether a download matches its .sig or .asc signature, and who signed it, with gpg |
| 178 | `hoard` | Archive inspector | Contents of 7z, RAR, TAR, ISO, CAB and other archives without unpacking, with 7-Zip, path tricks flagged |
| 179 | `emblem` | PGP key inspector | Who a PGP public key belongs to, its algorithm, size, expiry and fingerprint, without importing it |

### domain

| # | codename | tool | what it does |
|---|---|---|---|
| 180 | `roots` | DNS records | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once |
| 181 | `seal` | TLS certificate | Issuer, validity, alternative names, TLS version |
| 182 | `facade` | HTTP headers | Response headers and a security score |
| 183 | `envelope` | Email domain audit | MX, SPF, DMARC and DKIM: can mail be forged in this domain's name |
| 184 | `registry` | Domain registration | Registrar, dates, status, name servers (RDAP) |
| 185 | `rules` | robots.txt and sitemap | What it tells crawlers, and how many pages the sitemap lists |
| 186 | `route` | URL inspector | Parts, tracking parameters removed, defanged copy |
| 187 | `reflection` | Website overview | Title, description, redirects, response time, technology hints |
| 188 | `lineage` | Subdomains from certificates | Every name ever issued a public TLS certificate (Certificate Transparency) |
| 189 | `detour` | Redirect chain | Every hop a link takes before it lands, with status codes |
| 190 | `contact` | security.txt | Whether the site says how to report a vulnerability (RFC 9116) |
| 191 | `chorus` | DNS propagation | The same record asked from five public resolvers, to see if a change has spread |
| 192 | `idn` | International domains | Unicode domain to punycode and back, with a look-alike warning |
| 193 | `muzzle` | Defang and refang | Make URLs, IPs and emails unclickable for reports, or restore them |
| 194 | `rinse` | Tracking URL cleaner | Strips tracking parameters and unwraps Google, Facebook and Outlook redirects in a whole text |
| 195 | `postmark` | Email header analyzer | Route, delays, SPF/DKIM/DMARC results and spoofing signs from raw headers |
| 196 | `mailbox` | Email address check | Syntax, whether the domain takes mail, disposable or free provider, role address |
| 197 | `keystone` | DNSSEC check | Whether a domain's DNS answers are signed and validate, with keys, algorithms and the parent's DS record |
| 198 | `doppelganger` | Look-alike domains | Registered domains that differ from yours by a typo, a swapped letter, a look-alike character or another ending, with mail servers flagged |
| 199 | `squatter` | Subdomain takeover | Subdomains whose CNAME points to a deleted cloud service (GitHub Pages, Heroku, S3, Azure...) that someone else could claim |
| 200 | `palisade` | CSP and cookie check | A site's Content-Security-Policy and cookie flags: what would let injected scripts run or cookies leak |
| 201 | `crumb` | Set-Cookie audit | Check Set-Cookie headers offline: Secure, HttpOnly, SameSite, __Host-/__Secure- prefix rules, Domain scope and lifetime |
| 202 | `mailroom` | Mail transport security | MTA-STS policy, TLS reporting and BIMI logo: does mail to this domain have to arrive encrypted |
| 203 | `envoy` | SPF record audit | Check an SPF record you paste in: the too-many-lookups limit (10), a safe or missing all rule, and risky +all or ptr mechanisms — all offline |
| 204 | `edict` | DMARC record audit | Read a DMARC record you paste in: the policy (none/quarantine/reject), how much it covers, and whether reports are collected — offline |
| 205 | `wax` | DKIM record | Read a DKIM public-key record you paste in: key type and size, test/revoked flags, and allowed hash and service types — offline |
| 206 | `effigy` | Favicon hash | The MurmurHash3 of a favicon the way Shodan computes it, so you can hunt for every host serving the same icon. Paste the icon as Base64 |
| 207 | `annals` | Certificate transparency | Pull a domain's issued TLS certificates from the crt.sh transparency logs — a fast, passive way to find subdomains |
| 208 | `lantern` | Well-known files | Check which standard discovery and metadata files a site serves (.well-known, security.txt, sitemap) and flag any that should not be public |
| 209 | `prospect` | Subdomain brute force | Try a built-in list of common subdomain names against a domain and report the ones that resolve — active reconnaissance of your own domain |
| 210 | `lookalike` | Look-alike domain check | Spot a homograph phishing domain: find non-Latin letters that look like ordinary ones, show the Punycode the browser really sees, and the plain-ASCII skeleton |
| 211 | `philately` | Email address check | Validate an email address against the real syntax rules, split it into its parts, and flag sub-addressing, quoting and IP-literal domains |
| 212 | `registrar` | SPF lookup counter | Count the DNS lookups an SPF record forces — include, a, mx, ptr, exists and redirect each cost one, and more than ten makes the record fail (permerror) |
| 213 | `spawn` | Subdomain candidates | Build a list of likely subdomains for a domain from the usual names (vpn, dev, staging, api, admin …) to feed a resolver or the dns-bruteforce tool |
| 214 | `proclamation` | Build a DMARC record | Assemble a DMARC TXT record (_dmarc.yourdomain) from a policy, a report address and a rollout percentage — with a note on what it does |
| 215 | `gatekeeper` | Validate a domain | Check a domain name's syntax and break it into labels and TLD |
| 216 | `canon` | Canonicalize a URL | Normalize a URL: lowercase the host, drop the default port, sort query parameters and resolve ./.. path segments |
| 217 | `postcard` | Build a mailto link | Assemble a mailto: link with a subject, body and optional CC |
| 218 | `postbox` | Dissect an email address | Split an email into local part, domain and plus-tag, and show the Gmail-normalized form |
| 219 | `jar` | Parse a Cookie header | Split a request Cookie header (name=value; name=value) into a table |
| 220 | `ruling` | Explain a DMARC record | Parse a DMARC TXT record and explain each tag in plain language |
| 221 | `mechanic` | Explain an SPF record | Parse an SPF TXT record into its mechanisms and qualifiers with plain-language notes |
| 222 | `usher` | Parse robots.txt | Parse the text of a robots.txt file into per-agent allow and disallow rules and sitemaps |
| 223 | `surveyor` | Zone file lint | Check a BIND-style DNS zone file for missing SOA or $TTL, CNAME conflicts, targets missing their trailing dot and duplicates |
| 224 | `heraldry` | CAA record explain | Explain CAA records — which CAs may issue certificates, for wildcards too — and what is missing |

### network

| # | codename | tool | what it does |
|---|---|---|---|
| 225 | `district` | Subnet calculator | Network, broadcast, mask, address range, host count |
| 226 | `overlap` | CIDR overlap | Which networks overlap (one per line) |
| 227 | `echo` | Reverse DNS | Host name from an IP address (PTR) |
| 228 | `pulse` | TCP ping | Latency over a TCP connection, no root needed |
| 229 | `gates` | Port check | Open TCP ports on your own devices (use only on devices you own) |
| 230 | `face` | My addresses | Local addresses and the IP the internet sees, with a VPN check |
| 231 | `neighbors` | Local devices | Devices your machine sees on the LAN: IP, MAC, name, state |
| 232 | `wake` | Wake-on-LAN | Wake a sleeping machine on your network with a magic packet |
| 233 | `path` | Traceroute | The routers between you and a host, hop by hop |
| 234 | `current` | Download speed | How fast your connection downloads, measured against Cloudflare |
| 235 | `origin` | IP address owner | Which network, organisation and country an IP address is registered to (RDAP) |
| 236 | `maker` | MAC vendor | Which company made a network card, from its MAC address |
| 237 | `atlas` | IP location | Approximate country, city, time zone and network of an IP address (empty: your own) |
| 238 | `stopwatch` | HTTP timing | Where the time goes: DNS, connect, TLS, first byte and download |
| 239 | `sediment` | Packet capture summary | Protocols, top conversations, DNS lookups, web hosts and TLS names in a .pcap file, with tshark |
| 240 | `pillory` | IP blocklists | Whether an IP (your mail server, your home IP) is on spam blocklists (DNSBL), is a Tor exit or in Spamhaus DROP |
| 241 | `hexad` | IPv6 inspector | Full and short form, type and scope, reverse DNS name, and the MAC or IPv4 address hidden inside |
| 242 | `doublet` | ARP conflict check | One hardware address answering for several IPs, above all the router's: the sign of ARP spoofing (a man in the middle) or an IP conflict |
| 243 | `switchboard` | DNS setup | Which DNS servers this machine really asks, who runs them, and whether the lookups are encrypted |
| 244 | `berth` | Port lookup | What runs on a port number, or which port a service uses, and whether it is risky to expose, offline |
| 245 | `conduit` | WireGuard config check | Peers, allowed IPs, full or split tunnel, overlapping routes, keepalive and DNS of a wg0.conf, keys never shown |
| 246 | `quarry` | Docker Compose audit | Risky settings in a docker-compose.yml: privileged, docker.sock, ports open on every interface, host network, :latest, passwords in plain text |
| 247 | `hull` | Dockerfile audit | Risky lines in a Dockerfile: root user, unpinned base images, curl | sh, secrets in ENV/ARG, ADD from a URL, COPY . without .dockerignore |
| 248 | `tiler` | IP range to CIDR | Turn ranges like 10.0.0.5-10.0.0.20 into the fewest CIDR blocks, and merge a list of networks |
| 249 | `rampart` | nginx audit | Risky settings in an nginx config: old TLS, directory listing, the alias off-by-slash, missing security headers, version banner |
| 250 | `interpreter` | curl to code | Turn a curl command (copied from the browser's network tab) into Python requests and JavaScript fetch code |
| 251 | `footfall` | Web server access log | An nginx, Apache or Caddy access log in combined format: top visitors, pages, status codes, busiest hours, bots and scanners probing for weak spots |
| 252 | `drift` | Clock drift | How far this machine's clock is from a time server (NTP), with delay and stratum |
| 253 | `racetrack` | DNS resolver race | Which DNS resolver answers fastest from here: your own, Cloudflare, Google, Quad9 and others |
| 254 | `girth` | MTU calculator | What fits through stacked tunnels and links: inner MTU and TCP MSS after PPPoE, WireGuard, IPsec, VXLAN and others |
| 255 | `reservoir` | Bandwidth-delay | How big a TCP window a link needs, what one connection can reach at this latency, and what packet loss costs |
| 256 | `semaphore` | TCP flags | Read a set of TCP flags (SYN ACK …, a letters string like SA, or a number) and say what the packet means and which nmap scan sends it |
| 257 | `frisk` | HTTP header audit | Grade a set of HTTP response headers you paste in (for example from curl -I): missing security headers, version leaks and loose CORS, all offline |
| 258 | `partition` | Split a network | Divide a network into equal subnets: give a smaller prefix (e.g. /26) or how many pieces you need |
| 259 | `coalesce` | Merge CIDRs | Collapse a messy list of IP addresses and ranges into the fewest CIDR blocks that cover them |
| 260 | `dragnet` | Read an nmap scan | Turn an nmap XML file (nmap -oX) into a clean table of hosts, open ports, services and versions |
| 261 | `stakeout` | Compare two nmap scans | Compare an old and a new nmap XML scan: which ports and hosts opened, which closed — for watching a target over time |
| 262 | `eavesdrop` | Grab a service banner | Connect to a host and port and read the banner the service sends, optionally after a line you send (e.g. HEAD / HTTP/1.0) |
| 263 | `scrivener` | DNS zone transfer | Try a DNS zone transfer (AXFR) against a domain's name servers: a misconfigured server hands over every record at once |
| 264 | `rollcall` | Reverse DNS sweep | Ask for the PTR name of every address in a small range (up to /24): a quick map of what lives on a subnet |
| 265 | `dispatch` | Build a raw HTTP request | Assemble a raw HTTP/1.1 request you can paste into netcat, Burp or openssl s_client — handy for testing odd methods, headers and smuggling |
| 266 | `ordnance` | Classify an IPv4 address | Say what an IPv4 address is — public, private, loopback, link-local, carrier-grade NAT, multicast or reserved — plus its reverse-DNS name and its /24 |
| 267 | `mantle` | IP address number forms | Convert an IPv4 address to its decimal, hexadecimal, octal and dotless forms — the alternate notations used to slip past weak SSRF and allow-list filters |
| 268 | `muster` | List hosts in a subnet | Enumerate every usable host address in a CIDR block — a ready target list for a sweep you are authorized to run |
| 269 | `sentry2` | Build a capture filter | Turn plain criteria into a tcpdump/Wireshark capture filter (BPF) — pick host, port and protocol instead of remembering the syntax |
| 270 | `dissect` | Break down a URL | Split a URL into scheme, host, port, path, query and fragment, and flag the parts that matter for security — embedded credentials, odd ports, an IP host |
| 271 | `colon` | Reformat a MAC address | Rewrite a MAC address in every common notation — colons, dashes, Cisco dots and bare — and show its vendor prefix (OUI) and whether it is locally administered |
| 272 | `fence` | Is an IP in a subnet? | Check whether an IP address falls inside a CIDR block — works for IPv4 and IPv6 |
| 273 | `stitch` | IP range to CIDR | Turn a start–end IP range into the smallest set of CIDR blocks that covers it exactly — for firewall and allow-list rules |
| 274 | `lexicon4` | Validate a hostname | Check that a hostname follows the rules — label length, allowed characters, total length — and show its Punycode if it uses non-ASCII |
| 275 | `gamut` | Expand a port list | Turn a port specification — ranges, commas, or 'top20' — into a plain list of port numbers, with the well-known service names |
| 276 | `sounding` | Guess OS from TTL | Guess a host's operating system and the number of network hops from the TTL of a received packet — Linux starts at 64, Windows at 128 |
| 277 | `inverse` | Netmask and wildcard | Convert between a prefix length, a dotted netmask and a Cisco wildcard mask |
| 278 | `stretch` | MAC to EUI-64 | Derive the EUI-64 interface identifier and IPv6 link-local address from a MAC address |
| 279 | `tier` | Classify a port | Say which IANA range a TCP/UDP port falls in (well-known, registered, dynamic) |
| 280 | `ferry` | IPv4 inside IPv6 | Show the IPv4-mapped, IPv4-compatible and 6to4 IPv6 forms of an IPv4 address |
| 281 | `span` | Distance between IPs | Count how many addresses lie between two IP addresses, inclusive |
| 282 | `mesh` | Prefix reference | For a given IPv4 prefix length, show the netmask, wildcard, total and usable host counts |
| 283 | `weave` | Build a URL | Assemble a URL from its parts — scheme, host, port, path and query key=value lines |
| 284 | `postdate` | HTTP date | Convert between an HTTP date header (RFC 7231) and a Unix timestamp |
| 285 | `sniffer` | Parse a User-Agent | Guess the browser, engine and operating system from a User-Agent string (offline heuristics) |
| 286 | `checkpoint` | IP against a list | Check whether an IP address falls inside any CIDR in a list (one per line) — an ACL check |
| 287 | `arpa` | Reverse DNS name | Build the in-addr.arpa (IPv4) or ip6.arpa (IPv6) name used for a PTR lookup — no network |
| 288 | `larder` | Cache-Control explain | Explain a Cache-Control header (or a pasted response header block): who may cache it, for how long, and pitfalls |
| 289 | `transient` | Ephemeral ports | The local port range used for outgoing connections, reserved ports, and how much of the range is in use now |
| 290 | `sorter` | IP list sort | Pull every IPv4/IPv6 address out of text, sort them numerically, drop duplicates and count each one |

### wifi

| # | codename | tool | what it does |
|---|---|---|---|
| 291 | `airband` | Wi-Fi channel planner | Channel to frequency across 2.4, 5 and 6 GHz, which channels overlap, and which need DFS or are 6 GHz preferred-scanning |
| 292 | `keypad` | WPS PIN checksum | The last digit of a WPS PIN is a checksum of the first seven: check a full 8-digit PIN or complete a 7-digit one |
| 293 | `falloff` | RF link budget | Convert dBm and mW, work out EIRP from transmit power and antenna gain, and estimate free-space range at a frequency |
| 294 | `tellsign` | MAC address type | Read a MAC address: unicast or multicast, globally unique or a randomised/locally-administered address, and the vendor prefix |
| 295 | `roundup` | airodump-ng CSV | Read an airodump-ng CSV: access points with channel, encryption and signal, the clients seen, and the networks each client has probed for |
| 296 | `satchel` | Saved Wi-Fi networks | Wi-Fi networks saved on this machine (NetworkManager and wpa_supplicant), flagging open and weak ones and passwords stored in clear |
| 297 | `perch` | Nearby Wi-Fi | Scan the networks in range with nmcli: name, channel, signal and security, flagging open networks and ones with WPS |
| 298 | `regency` | Wireless regulatory domain | The wireless regulatory domain this machine uses and what it allows: channels, power limits and which bands need DFS |
| 299 | `turnpike` | Captive portal check | Whether the current network hijacks your connection with a captive portal, by asking the standard connectivity-check URLs |
| 300 | `clasp` | WPA hash line | Read a captured WPA hash in hashcat 22000 format: whether it is a PMKID or a 4-way handshake, the network name and the two MAC addresses |
| 301 | `grip` | Parse a PMKID / hash line | Break a captured WPA PMKID or hash line (hashcat 22000 / old 16800 format) into its parts — AP MAC, client MAC and network name — for your own captures |
| 302 | `eviction` | 802.11 deauth reasons | Explain a Wi-Fi deauthentication or disassociation reason code, and what a deauth flood is — so you can recognise one in your own capture |
| 303 | `tuner` | Wi-Fi channel ↔ frequency | Convert between a Wi-Fi channel number and its centre frequency across the 2.4, 5 and 6 GHz bands |
| 304 | `allotment` | Channel plan | Suggest non-overlapping Wi-Fi channels for several access points so they do not jam each other — 1/6/11 on 2.4 GHz, spaced channels on 5 GHz |

### encoding

| # | codename | tool | what it does |
|---|---|---|---|
| 305 | `mask` | Base64 | Encode and decode, URL-safe variant too |
| 306 | `percent` | URL encoding | Percent-encode and decode |
| 307 | `hex` | Hex | Text to hex and back |
| 308 | `fingerprint` | Text hash | MD5, SHA-1, SHA-2, SHA-3 and BLAKE2 at once |
| 309 | `stamp` | JWT decoder | Header and claims without verifying the signature, with expiry |
| 310 | `glyphs` | Unicode inspector | Hidden and deceptive characters: invisible, direction overrides, look-alikes |
| 311 | `entities` | HTML entities | < > & " and back |
| 312 | `lineup` | Hash identifier | Guess which algorithm made a hash from its length and format |
| 313 | `signet` | HMAC | Sign a message with a secret key, as webhooks and APIs do |
| 314 | `spectrum` | Base32, Base85, Ascii85 | Encode or decode the other base encodings |
| 315 | `quoted` | Quoted-printable | Quoted-printable and MIME encoded words (=?UTF-8?B?…?=) from e-mails, both ways |
| 316 | `codex` | Classic ciphers | Atbash, ROT47, Vigenère and XOR both ways, plus single-byte XOR solving for puzzles and CTFs |
| 317 | `unravel` | Script unraveller | Peels Base64, gzip, hex, char codes and PowerShell -EncodedCommand off a suspicious script, layer by layer, and lists the URLs and IPs inside |
| 318 | `cairn` | Base58 | Base58 and Base58Check as used by Bitcoin addresses, IPFS hashes and Solana keys, with the checksum verified |
| 319 | `loom` | Protobuf decoder | Read a Protocol Buffers message without its .proto schema: field numbers, numbers, text and nested messages |
| 320 | `ripple` | Checksums | CRC-8, CRC-16 (Modbus, XMODEM, CCITT), CRC-32, CRC-32C, Adler-32, Fletcher and XOR of text or hex bytes, for firmware and serial protocols |
| 321 | `rune` | CBOR decoder | Read a CBOR item (IoT, WebAuthn, COSE) from hex or Base64 as JSON, with tags and byte strings shown |
| 322 | `prism` | ANSI escape codes | Explain or strip the color and cursor codes in terminal output, logs and prompts (\x1b[31m, \e[0m, ^[[1m) |
| 323 | `capsule` | Data URI | Decode a data: URI (type, size, what is inside) or turn a small file into one for HTML or CSS |
| 324 | `bellows` | Decompress blob | Unpack a gzip, zlib, raw deflate, bzip2 or xz blob pasted as base64 or hex (SAML requests, logs, cookies) |
| 325 | `pellet` | MessagePack decoder | Read MessagePack (Redis, Fluentd, game saves, RPC) from hex or Base64 as JSON, with binary, ext types and timestamps shown |
| 326 | `mantissa` | Floating point bits | How a number is stored as a 32- and 64-bit float: sign, exponent, mantissa, hex, and the rounding error |
| 327 | `relic` | uuencode | The old Unix-to-Unix encoding of mail and Usenet attachments, with its begin/end lines |
| 328 | `quill` | Base45 | RFC 9285 Base45, the encoding inside EU health certificate and other QR payloads |
| 329 | `seedbed` | Bencode | BitTorrent's bencoding (also in DHT and tracker replies) decoded into readable JSON, binary strings shown by length |
| 330 | `helix` | Bech32 | Decodes and encodes Bech32 and Bech32m strings: Bitcoin SegWit and Taproot addresses, Nostr npub/note keys, Cosmos and Lightning prefixes |
| 331 | `spool` | LEB128 varints | Encodes and decodes LEB128 and protobuf varints: unsigned, signed (WebAssembly, DWARF) and zigzag |
| 332 | `pivot` | ROT / Caesar | Rotate letters by every amount at once (all 25 Caesar shifts), plus ROT13 and ROT47 — for quick puzzle and CTF solving |
| 333 | `chaos` | String entropy | Shannon entropy of a string and what it suggests: plain text, Base64/hex encoding, or random/encrypted data |
| 334 | `diviner` | Detect encoding | Work out which encoding a blob is — Base64, Base64url, Base32, Base58, Base85, hex or URL — and show what it decodes to |
| 335 | `sundial` | Decode a timestamp | Read a mystery number as a date in every common clock: Unix seconds/millis/micros/nanos, Windows FILETIME, and Apple/Cocoa time |
| 336 | `chronomancer` | Decode a UUID | Read a UUID: its version and variant, and for time-based v1 and v7 the timestamp hidden inside |
| 337 | `talisman` | Identify by magic bytes | Name a file type from the first bytes of its header, pasted as hex or Base64 — handy when an extension is wrong or missing |
| 338 | `husk` | PEM blocks | List the PEM blocks in pasted text (certificates, keys, CSRs): the type of each and how many bytes it holds, without needing openssl |
| 339 | `transcode` | Character encoding | Show a string's bytes in UTF-8, UTF-16 and Latin-1, and try to repair mojibake (text wrongly decoded as Latin-1) |
| 340 | `zigzag` | Rail fence cipher | The rail fence (zig-zag) transposition cipher used in puzzles and CTFs: encode or decode with a chosen number of rails |
| 341 | `overencode` | URL-encoding variants | Several percent-encodings of a string — full, double and mixed-case — the forms used to slip payloads past web filters and WAFs during authorized testing |
| 342 | `menagerie` | Decode escape sequences | Decode the mixed numeric escapes used to hide payloads — backslash-xHH, backslash-uHHHH, %HH, %uHHHH, HTML entities and octal — back into plain text, all at once |
| 343 | `modulus` | RSA helper (small keys) | Work with small RSA keys the way CTF challenges give them — factor the modulus n, derive the private exponent d, and decrypt a ciphertext if you paste one |
| 344 | `checkmark` | CRC checksums | Compute CRC-32 and CRC-16/CCITT checksums of text or hex — the error-check values used in file formats and protocols |
| 345 | `millstone` | PBKDF2 key derivation | Stretch a password into a key with PBKDF2-HMAC — the slow hash behind many login systems. Shows the derived key as hex |
| 346 | `ransacker` | Caesar brute force | Show all 26 shifts of a Caesar-ciphered text at once, so you can eyeball the one that reads as English — the fastest way to crack it |
| 347 | `stream` | RC4 cipher | Encrypt or decrypt with RC4 — a broken stream cipher still seen in old protocols and CTF challenges. Data and output are hex; decryption is the same operation |
| 348 | `quintet` | All the hashes | Compute MD5, SHA-1, SHA-256, SHA-512 and CRC-32 of text or hex in one go — handy for identifying or matching a value |
| 349 | `dash` | Morse code | Translate text to and from Morse code — words split by '/', letters by spaces |
| 350 | `soroban` | Base36 | Convert a whole number to and from base-36 (digits and letters) |
| 351 | `condense` | Base62 | Convert a whole number to and from base-62 (0-9 A-Z a-z) — short ids and URL shorteners |
| 352 | `reflect` | Gray code | Convert a whole number to and from reflected binary (Gray code) |
| 353 | `serpent` | Zig-zag encode | Protobuf zig-zag encode a signed 64-bit integer to an unsigned one, or decode it back |
| 354 | `tablet` | A1Z26 cipher | Replace letters with their position in the alphabet (a=1 … z=26), or turn the numbers back |
| 355 | `verulam` | Baconian cipher | Francis Bacon's A/B cipher — each letter becomes five A/B symbols (i=j, u=v) |
| 356 | `checkerboard` | Polybius square | Encode letters as row/column digit pairs on a 5×5 Polybius square (i=j) |
| 357 | `linear` | Affine cipher | Affine cipher E(x) = (a·x + b) mod 26 — a must be coprime with 26 |
| 358 | `spartan` | Scytale cipher | Spartan scytale transposition — wrap the text around a rod of N columns |
| 359 | `chronos` | Unix time convert | Convert an ISO date-time to a Unix timestamp and back (UTC) |
| 360 | `wheel` | Damm check digit | Compute the Damm check digit for a number, or validate a number that already carries one |
| 361 | `dihedral` | Verhoeff check digit | Compute the Verhoeff check digit for a number, or validate one that carries it |
| 362 | `parity` | Hamming(7,4) | Encode 4 data bits into a 7-bit Hamming code, or decode 7 bits and correct a single-bit error |
| 363 | `cadence` | Manchester encoding | Manchester line coding (IEEE 802.3): 0 → 01, 1 → 10 — encode a bit string or decode one |
| 364 | `surrogate` | Text as bytes | The exact bytes of text in UTF-8, UTF-16, UTF-32, Latin-1 and Windows-1250, plus each character's code point |
| 365 | `tabulator` | BCD | Packed binary-coded decimal both ways — digits to hex nibbles and back, as used in SIM cards, RTC chips and smart meters |
| 366 | `seesaw` | Endianness | Read hex bytes as 16, 32 and 64-bit integers and floats, little- and big-endian side by side |

### generate

| # | codename | tool | what it does |
|---|---|---|---|
| 146 | `silhouette` | Env example | Turns a .env into a .env.example: same keys, comments and order, secret values removed |
| 367 | `key` | Password generator | Cryptographically strong passwords |
| 368 | `strength` | Password strength | Estimated entropy and crack time (the password never leaves your machine) |
| 369 | `id` | UUID generator | v4 (random), v7 (time-ordered), v5 (from a name) |
| 370 | `token` | Random token | For API keys, secrets, salts |
| 371 | `beacon` | Wi-Fi QR code | Guests join your network by scanning, no typing (nothing is saved to disk) |
| 372 | `pin` | TOTP code | The current 2FA code for a secret you own, to test an authenticator setup |
| 373 | `phrase` | Passphrase generator | Several random words: easy to type, hard to guess |
| 374 | `audit` | IBAN and card number check | Validate an IBAN or a Luhn number (cards, IMEI) and show the check digit |
| 375 | `mimic` | MAC address maker | Random locally administered MAC addresses in every notation, optionally keeping a vendor prefix |
| 376 | `kiln` | Self-signed certificate | A certificate and key for a home server or test site (names and IPs in SAN), with openssl; the key is saved with owner-only access |
| 377 | `wicket` | htpasswd line | Make a line for an Apache/nginx .htpasswd file: the apr1 (MD5) or SHA-1 format. Audit an existing file with the security htpasswd tool |
| 378 | `notary` | Mint a JWT | Build and sign a JSON Web Token with HMAC (HS256/384/512) for testing your own API — paste a claims object and a secret |
| 379 | `credential` | HTTP Basic auth | Build an Authorization: Basic header from a username and password, and decode one back — for API testing |
| 380 | `callback` | Reverse shell lines | Reverse-shell one-liners for a listener you control, in the main languages — for authorized penetration testing. Start a listener with: nc -lvnp <port> |
| 381 | `shards` | Split a secret | Split a secret into several random shares that reveal nothing on their own and only reconstruct it when XORed all together (a simple all-or-nothing scheme) |
| 382 | `metronome` | Build a cron line | Assemble a crontab schedule from its five fields, checking each is in range — minute, hour, day of month, month, day of week |
| 383 | `concierge` | SSH config entry | Build a ~/.ssh/config Host block so you can connect with a short name instead of a long command line |
| 384 | `mote` | Generate a Nano ID | A compact, URL-safe random id (Nano ID) — shorter than a UUID and safe in links and filenames |
| 385 | `chaff` | Random bytes | Cryptographically random bytes in the form you need — hex, Base64 or URL-safe Base64 — for keys, salts and nonces |
| 386 | `heritage` | Deterministic UUID (v5) | A UUID that is always the same for the same name — version 5, derived from a namespace and a name, for stable ids |
| 387 | `sluice` | Make a URL slug | Turn a title into a clean URL slug — lowercase, accents removed, spaces and punctuation collapsed to single hyphens |
| 388 | `muster3` | Batch of passwords | Generate several strong random passwords at once — for provisioning accounts or seeding a password manager |
| 389 | `activation` | License key | Generate a formatted product/license key in grouped blocks, like ABCD-EFGH-JKLM-NPQR |
| 390 | `digit` | Numeric PIN | Generate a random numeric PIN of a chosen length, avoiding obvious sequences and repeats |
| 391 | `scatter` | Random IP addresses | Generate random IPv4 addresses, optionally from inside a given subnet — useful test data for logs and allow-lists |
| 392 | `quarantine` | Blocklist entries | Turn a list of domains into /etc/hosts or Pi-hole block entries that point them at a dead address |
| 393 | `ramp` | Number sequence | Generate an arithmetic sequence from a start value, a step and a count |
| 394 | `rainbow` | Colour gradient | Generate a list of hex colours stepping evenly from one colour to another |
| 395 | `notice` | License header | Generate an SPDX copyright header in the comment style of your language |
| 396 | `plastic` | Test card numbers | Generate fake but Luhn-valid card numbers for testing checkout forms (never real accounts) |
| 397 | `teller` | Test IBAN | Generate a structurally valid (but fake) IBAN for a country code, for testing forms |
| 398 | `d20` | Roll dice | Roll dice in NdM notation (e.g. 3d6, 1d20) and show the total |
| 399 | `tossup` | Flip coins | Flip a number of fair coins and count heads and tails |
| 400 | `swatch` | Random colours | Generate a number of random hex colours |
| 401 | `decoy` | Sample email addresses | Generate fake example.com email addresses for test fixtures |
| 402 | `lots` | Pick at random | Pick a number of items at random from a list you provide (one per line) |
| 403 | `screen` | .gitignore maker | A sensible .gitignore for a language, with secrets (.env), logs, OS and editor junk always excluded |
| 404 | `turnkey` | robots.txt maker | Write a robots.txt — allow all, block all or block AI crawlers, with private paths and a sitemap |
| 405 | `waypoint` | SSH config entry | A ready ~/.ssh/config Host block with user, port, key and jump host |
| 406 | `promotion` | Next version | Every next semantic version from the current one — major, minor, patch and pre-releases |
| 407 | `inkblot` | QR code | Any text or link as a QR code in the terminal, also saved as a PNG under ~/ego/output/qr |
| 408 | `rendezvous` | Calendar event | An .ics event file any calendar app imports, saved under ~/ego/output/ics |

### machine

| # | codename | tool | what it does |
|---|---|---|---|
| 409 | `ears` | My listening ports | What listens on your machine, which program, and whether the network can reach it |
| 410 | `self` | System overview | Host, OS, uptime, load, memory, disks |
| 411 | `hideout` | Leaked secrets | Keys, tokens and hardcoded passwords in your own code |
| 412 | `crowd` | Top processes | What uses your CPU and memory right now |
| 413 | `habits` | Autostart audit | Everything that starts by itself: autostart, services, timers, cron, Run keys |
| 414 | `charge` | Battery | Charge, whether it is plugged in, and time left |
| 415 | `fever` | Temperatures | CPU, GPU, disk and other sensor temperatures and fans |
| 416 | `flow` | Network traffic | Live upload and download per network interface over two seconds |
| 417 | `climate` | PATH audit | Missing, duplicate and writable folders in PATH, a common way to hijack commands |
| 418 | `keyring` | SSH key audit | Your SSH keys: type, strength, passphrase, file permissions and authorized_keys |
| 419 | `terrain` | Disks | Every mounted disk: size, used, free and a warning when one is nearly full |
| 420 | `armory` | Outside programs | Which outside programs the security and media tools use (nmap, trivy, exiftool...), and installs the missing ones |
| 421 | `airwaves` | Wi-Fi around you | Nearby Wi-Fi networks with signal, channel and security; open and outdated ones flagged |
| 422 | `tether` | USB devices | Everything plugged in over USB: maker, product, speed and the driver it uses |
| 423 | `casualties` | Failed services | systemd services that crashed or failed to start, and this boot's error messages |
| 424 | `dawn` | Boot time | How long the last boot took (firmware, loader, kernel, userspace) and the slowest services, with systemd-analyze |
| 425 | `almanac` | Scheduled jobs | Everything that runs on a timer: cron tables and systemd timers, with jobs that download, hide or run from temp folders flagged |
| 426 | `anchor` | Mounted file systems | Every mounted disk, network share and tmpfs with read-only, noexec and nosuid flags, how full it is, and failed mounts |
| 427 | `grievances` | Error log summary | Errors in the systemd journal grouped by service: how many, how bad, and the last message (this boot, the previous one or 24 hours) |
| 428 | `furnace` | Graphics cards | Every GPU with its driver, load, memory, temperature, power and connected screens, plus which programs use NVIDIA memory |
| 429 | `ballast` | Swap and zram | Swap devices and files, zram compression, swappiness, and which programs have memory pushed out to swap |
| 430 | `phantoms` | Deleted but open files | Files that were deleted but a running program still holds open: their disk space only comes back when that program closes them |
| 431 | `visitors` | Login history | Who logged in to this machine, from where and when, reboots and crashes, from the login records (Linux) |
| 432 | `newcomers` | Package history | What was installed, upgraded and removed lately, from the pacman or dpkg log (Linux) |
| 433 | `cogs` | Kernel modules | Loaded Linux kernel modules: memory, who uses them, out-of-tree and unsigned ones, unused ones |
| 434 | `keyholes` | Open files | Which processes hold the most open files and sockets, against their own limit and the system-wide one |
| 435 | `limbo` | Stuck processes | Zombie processes nobody collected and processes stuck waiting on disk or network (state D), with their parents |
| 436 | `bedrock` | fstab audit | Checks /etc/fstab before the next boot: device names that can change, network shares that can hang the boot, passwords in the file, duplicate mount points |
| 437 | `undercover` | Environment secrets | Scan this process's environment variables for API keys, tokens and passwords, and for risky loader variables like LD_PRELOAD |
| 438 | `footprints` | Shell history scan | Read your shell history files for passwords and tokens typed on the command line, and for risky commands (curl | sh, chmod 777, reverse shells) |
| 439 | `cohort` | My groups | The groups your account belongs to and which of them hand out dangerous power (docker, disk, sudo, shadow) |
| 440 | `understudy` | Library injection check | Check the three ways a shared library can be force-loaded into programs: the LD_PRELOAD and LD_LIBRARY_PATH variables and the /etc/ld.so.preload file |
| 441 | `almshouse` | NFS exports audit | Read /etc/exports and flag network shares that are open to everyone or let remote root stay root (no_root_squash) |
| 442 | `endowment` | File capabilities | List programs that carry Linux file capabilities (getcap): a quieter route to extra power than SUID, and a privilege-escalation path worth checking |
| 443 | `ordinance` | Login & password policy | The machine's password-ageing and login rules from /etc/login.defs: maximum age, minimum length, hashing rounds, and whether they meet common baselines |
| 444 | `hatch` | Docker socket exposure | Check whether the Docker socket is present and whether your account can use it — access to it is effectively root on the host |
| 445 | `flypaper` | World-writable directories | Check that shared writable directories (/tmp, /var/tmp, /dev/shm) have the sticky bit so users cannot delete each other's files, and flag any that do not |
| 446 | `doorman` | SSH server config audit | Read the SSH daemon's config and flag the weak settings — root login, password login, empty passwords, agent and X11 forwarding |
| 447 | `incantation` | Shell startup file audit | Scan your shell startup files (.bashrc, .zshrc, .profile) for the tricks malware and pranksters leave behind — PATH hijacks, command aliases, piped downloads |
| 448 | `lookup` | Environment variable | Show the value of an environment variable; list entries separately when it is a PATH-style list |
| 449 | `blueprint` | Parse a systemd unit | Parse a systemd unit file's text into its sections and keys |
| 450 | `tenancy` | Parse a hosts file | Parse the text of a hosts file into IP/hostname entries and flag duplicate hostnames |
| 451 | `selfie` | Who and where am I | Show the current user, process, working directory and Python runtime |
| 452 | `flare` | POSIX signals | List the signals this platform knows, with their numbers |
| 453 | `tombstone` | Explain an exit code | Explain what a process exit code means — application error, signal termination or shell convention |
| 454 | `governor` | CPU frequency | Current, minimum and maximum clock of every core, the frequency governor, energy preference and turbo state |
| 455 | `dialect` | Language and region | Locale variables, character encoding, time zone and keyboard layout this session runs with |

### flipper

| # | codename | tool | what it does |
|---|---|---|---|
| 456 | `dolphin` | Flipper status | Firmware, hardware, battery and SD card of a Flipper Zero on USB |
| 457 | `burrow` | Flipper files | Browse the Flipper's SD card: folders and files with sizes |
| 458 | `stash` | Flipper backup | Copies a Flipper folder to this computer and checks every file with MD5 |
| 459 | `hatchery` | Flipper apps | Installed apps (.fap) by category, with sizes |
| 460 | `whisper` | Flipper log | Records what the Flipper logs for a few seconds, for chasing app or radio problems |
| 461 | `parcel` | Flipper upload | Sends a file from this computer to the Flipper and verifies it with MD5 |
| 462 | `scroll` | Flipper file reader | Explains .sub, .ir, .nfc, .rfid and .ibtn files, local or on the Flipper |
| 463 | `relay` | Flipper signal file | Read a saved .sub, .ir, .rfid, .nfc or .ibtn file on this computer: frequency, protocol, buttons, card type, no Flipper needed |

### Flipper Zero

Plug the Flipper in over USB (unlocked, no app running, qFlipper closed) and the flipper tools find it on their own; the port field is only for when you have more than one. They talk to the Flipper's own command line, so any firmware works (official, Momentum, Unleashed). Backups and uploads are checked file by file with MD5. The default backup mode keeps one mirror folder and only downloads new and changed files. USB moves about 130 KB/s, so a backup over 500 MB stops with an estimate instead of running for hours: use a card reader for the whole SD card. On Linux the serial port needs your user in the `uucp` (Arch) or `dialout` (Debian, Ubuntu) group. Nothing here transmits radio, infrared or BadUSB: ego reads, backs up and explains your files.

### security

| # | codename | tool | what it does |
|---|---|---|---|
| 464 | `sonar` | Port and service scan | Open ports, services and versions with nmap, read from its XML output |
| 465 | `temper` | TLS audit | Protocols, ciphers, certificate and known TLS weaknesses of a server, graded with testssl.sh |
| 466 | `cipher` | TLS ciphers | Quick list of protocols and ciphers a server accepts, weak ones marked, with sslscan |
| 467 | `handshake` | SSH audit | Key exchange, host keys, ciphers and MACs of an SSH server with what to remove, via ssh-audit |
| 468 | `sweep` | Vulnerability templates | Known vulnerabilities, exposures and misconfigurations of a website with nuclei templates (no DoS, fuzzing or brute force) |
| 469 | `probe` | Web server check | Outdated server software, risky files and missing hardening on a web server, with nikto (DoS tests off) |
| 470 | `tunnel` | Hidden paths | Forgotten files and folders on your website (backups, .git, admin panels) with ffuf |
| 471 | `badge` | Web technologies | Server, framework, CMS, libraries and their versions behind a website, with whatweb |
| 472 | `shield` | Firewall detection | Whether a website sits behind a web application firewall or CDN, and which one |
| 473 | `triage` | Vulnerable dependencies | Known CVEs in a project's dependencies, plus leaked secrets and risky Dockerfile or Terraform settings, with trivy |
| 474 | `informant` | Secrets in git history | Passwords, keys and tokens ever committed to a repository, even if deleted since, with gitleaks (values redacted) |
| 475 | `inspection` | Hardening audit | How well this Linux machine is hardened: warnings, suggestions and a score, with Lynis |
| 476 | `omen` | YARA scan | Match files against YARA rules, e.g. malware signatures you downloaded or wrote |
| 477 | `armor` | Binary hardening | Which exploit mitigations a program was built with: RELRO, canary, NX, PIE, FORTIFY, CFI |
| 478 | `bulwark` | Kernel hardening | Kernel and network settings (sysctl), lockdown and Secure Boot of this Linux machine, with the lines to fix them |
| 479 | `elevator` | SUID audit | Programs that run with root or group rights (SUID/SGID): unusual ones and known escape hatches flagged |
| 480 | `cellar` | Shared folders | Windows and Samba shares a server offers to anyone without a password, and which ones can be read |
| 481 | `chatter` | SNMP exposure | Whether a router, printer or NAS answers SNMP with a community string, and what it tells |
| 482 | `droid` | Android app inspector | Package, version, permissions, debuggable and backup flags, packers and obfuscators of an APK; deep mode also finds secrets and URLs |
| 483 | `bulletin` | CVE details | What a CVE is, how severe, whether it is exploited in the wild (CISA KEV) and how likely (EPSS) |
| 484 | `oracle` | Package vulnerabilities | Known vulnerabilities of one package version from OSV.dev (PyPI, npm, crates.io, Go, Maven and more) |
| 485 | `breach` | Leaked password check | Whether a password appears in known data breaches (Have I Been Pwned); only 5 characters of its SHA-1 hash leave this computer |
| 486 | `antidote` | Virus scan | Scans a file or folder for known malware with ClamAV; nothing is uploaded anywhere |
| 487 | `pulpit` | WordPress check | WordPress version, theme, plugins, exposed backups and readme files of your site, with WPScan (passive, no user enumeration) |
| 488 | `harbor` | Container audit | Running containers that are privileged, run as root, use the host network, mount the Docker socket or publish ports to everyone |
| 489 | `gatehouse` | SSH server settings | The SSH server settings of this machine (or a pasted sshd_config) against a hardened baseline |
| 490 | `advisory` | Vulnerable packages | Installed system packages with known vulnerabilities and whether an update fixes them (arch-audit or debsecan) |
| 491 | `roster` | Local accounts | Who can log in to this machine: root-equivalent users, accounts without a password, admin group members and odd home folders |
| 492 | `loose` | World-writable files | Files and folders any user can change: writable configs, scripts and folders without the sticky bit are how others plant code |
| 493 | `signpost` | Hosts file | Entries in the hosts file that send well-known sites (updates, banks, antivirus) somewhere else |
| 494 | `bastion` | Boot and kernel trust | Secure Boot, kernel lockdown, module signature enforcement and why the kernel is tainted (unsigned or out-of-tree drivers) |
| 495 | `fortress` | Service sandboxing | How exposed each systemd service is (0 = locked down, 10 = full access), from systemd-analyze security, worst first |
| 496 | `passport` | SSH client settings | Your ~/.ssh/config: hosts, agent and X11 forwarding, disabled host key checks, weak ciphers and key file permissions |
| 497 | `guestbook` | Known SSH hosts | Your ~/.ssh/known_hosts: every server key with its fingerprint, weak or short keys, hosts with conflicting keys, unhashed names |
| 498 | `turnstile` | htpasswd audit | Which hash each user in an .htpasswd file uses (bcrypt, apr1, SHA, DES, plain text) and which ones to redo |
| 499 | `doorbell` | SSH host key check | Fetch a server's SSH host keys with ssh-keyscan and compare them with your known_hosts: same, new or CHANGED |
| 500 | `warden` | sudo rules audit | Who may run what as root in sudoers: NOPASSWD, ALL, commands that open a shell, wildcards, LD_PRELOAD and other risky defaults |
| 501 | `veneer` | SVG audit | Find what makes an SVG unsafe to upload or inline: scripts, event handlers, javascript: links, XML entities, foreignObject and remote loads |
| 502 | `echoes` | Password reuse in an export | Which passwords repeat across sites in a password manager CSV export (Bitwarden, Firefox, Chrome, KeePassXC). Nothing is saved |
| 503 | `fissures` | CPU vulnerabilities | Spectre, Meltdown, MDS, Retbleed and the rest: what the kernel says about this processor, mitigations, SMT and microcode |
| 504 | `crossing` | CORS check | Whether other websites can read your site's or API's responses: reflected and null origins, wildcards, loose prefix and suffix matching |
| 505 | `gavel` | HTTP methods | Which HTTP methods a server allows: the OPTIONS list, TRACE echo, WebDAV and a made-up method; sends nothing that changes data |
| 506 | `cartographer` | JavaScript endpoints | API paths, outside services and secret-looking keys inside a website's own JavaScript |
| 507 | `fossils` | Archived URLs | Every address of a domain the Internet Archive has seen: forgotten files, parameters and subdomains, without touching the site |
| 508 | `sprint` | Fast port sweep | All 65535 TCP ports of a host in seconds with RustScan; hand the open ones to sonar (nmap) for versions |
| 509 | `profiler` | Hashcat mode | Identify a hash from its shape and length and give the hashcat -m mode to crack it (your own hashes only); pairs with the encoding hash-id tool |
| 510 | `forgery` | JWT weaknesses | Check a JSON Web Token for the classic problems: alg none, HMAC/RSA confusion, no expiry, already expired, and sensitive data in the payload |
| 511 | `siphon` | NTLM hash | The NTLM hash Windows stores for a password, to compare against a dump or test pass-the-hash on your own accounts |
| 512 | `hourglass` | Password crack time | How long a password would stand up to offline guessing: its character set and length against several attacker speeds (your own passwords) |
| 513 | `masterkey` | Default credentials | Look up the factory default username and password for a device or service, to check your own gear has been changed |
| 514 | `tribunal` | CVSS score | Turn a CVSS 3.1 vector string into a base score and severity rating |
| 515 | `bloodhound` | Secrets in text | Scan any pasted text, config or log for API keys, tokens, private keys and passwords — not just git history |
| 516 | `lure` | Phishing URL check | Score a URL for phishing tricks: a look-alike domain in a long host, an @ in the URL, an IP address, punycode, many subdomains and risky top-level domains |
| 517 | `quiver` | Injection test strings | A short cheat sheet of probe strings for the main web injection classes, for testing sites you are authorized to test |
| 518 | `anvil` | Password wordlist mutations | Grow a few base words into a candidate password list the way people actually alter words: capitals, leet, years and common suffixes (authorized cracking only) |
| 519 | `breakout` | SUID/sudo abuse | Known ways to turn a common program into a shell or file read when it runs as root through sudo or the SUID bit — check what your elevator/suid/sudoers tools found |
| 520 | `counterfeit` | Forge a JWT (alg none) | Rewrite a JWT into the forgeries servers sometimes accept: an unsigned alg:none token and the same claims with a tampered role, to test your own validation |
| 521 | `picklock` | Crack a weak JWT secret | Try a list of common weak secrets against an HS256/384/512 token to see if it was signed with a guessable key — test your own tokens |
| 522 | `spyglass` | Search dorks | Ready-made Google, Shodan and GitHub search queries to find exposed files, panels and secrets for a domain you are assessing |
| 523 | `locksmith` | Crack a hash (dictionary) | Try common passwords against a hash you hold, to prove a weak one — supports MD5, SHA-1, SHA-256, SHA-512 and NTLM. Your own hashes only |
| 524 | `parley` | TLS cipher suite | Break down a TLS cipher suite — key exchange, authentication, encryption and MAC — and flag the weak parts (RC4, DES, CBC, MD5, no forward secrecy) |
| 525 | `sidestep` | Access-control bypass headers | The HTTP headers worth trying when a path returns 403 or an IP allow-list blocks you — spoofed client IPs and alternate-path headers, for authorized testing |
| 526 | `docket` | Parse a CVE id | Validate a CVE identifier and build the links to look it up — NVD, MITRE and the CISA known-exploited list |
| 527 | `taxon` | Look up a CWE | Name a CWE weakness id, or list the common ones — the standard categories behind most web and application vulnerabilities |
| 528 | `escarp` | Build a CSP header | Assemble a Content-Security-Policy that locks a page to its own origin, with optional allowances — a strong default to tighten from. Analyse an existing one with the csp tool |
| 529 | `ratchet` | HSTS header | Build or read a Strict-Transport-Security header — how long browsers are forced onto HTTPS, and the preload and subdomain flags |
| 530 | `innards` | SSRF metadata endpoints | The internal cloud metadata URLs an SSRF is usually pointed at to steal credentials — for testing systems you are authorized to assess |
| 531 | `parapet` | Risky open ports | Check a list of open ports against the services that should almost never face the internet — databases, remote desktop, plaintext logins |
| 532 | `battlements` | Grade response headers | Paste a set of HTTP response headers and get a grade on the security ones — which are present, which are missing, and what each defends against |
| 533 | `padlock` | Unix permissions | Translate a Unix permission between octal (0644) and symbolic (rw-r--r--), including setuid/setgid/sticky |
| 534 | `shroud` | Explain a umask | Show the default file and directory permissions that result from a umask |
| 535 | `battlement` | Analyze a CSP header | Parse a Content-Security-Policy header into its directives and flag weak settings |
| 536 | `regalia` | Explain a Linux capability | Explain what a Linux capability grants and how dangerous it is |
| 537 | `ruleset` | Check a password policy | Check a password against length and character-class rules (validation only, not strength scoring) |
| 538 | `redoubt` | Analyze an HSTS header | Parse a Strict-Transport-Security header and warn about a short max-age or missing flags |
| 539 | `edicts` | Permissions-Policy explain | Explain a Permissions-Policy (or old Feature-Policy) header: which browser features are off, self-only or open to every origin |

The scanners in this category only run after you confirm that the target is yours or that you have written permission to test it. Targets are checked before they reach the scanner (one host or a network up to /24, no option injection), DoS, fuzzing, brute force and default-login templates are switched off, and request rates are kept low. The local tools (trivy, gitleaks, Lynis, YARA, checksec, kernel hardening, SUID audit, Android app inspector) look at your own projects, apps and machine. The lookups (CVE details, package vulnerabilities, leaked password check) only read public databases; the password check sends nothing but the first 5 characters of the password's SHA-1 hash.

## Plugins

A tool can also be a program in any language: a folder in `~/ego/plugins/` with an `ego-plugin.json` that names the command, the category and the form fields. ego passes the values as JSON on stdin and as `EGO_<FIELD>` environment variables, and shows what the program prints. [plugins/](plugins/) has the format and three examples in Ruby, Rust and shell; `ego --plugins` shows what loaded.

To try a plugin you have not written yourself, start ego with `ego --sandbox` (Linux, needs bubblewrap: `ego install bwrap`). ego then runs with an empty home folder, no network and a read-only system; plugins are mounted read-only, and results and settings live in a temporary folder that is deleted on exit. It works with `ego --sandbox run <tool> ...` too. Network tools fail inside it, by design.

## Scope

ego works on things you own and things you are authorized to test: your files, your machine, your devices, your domains, plus public facts about servers, games, groups and repositories. The network, wifi and security categories include active and offensive tools — reconnaissance, credential and hash cracking, payload and reverse-shell generation, SSRF and bypass helpers — for authorized penetration testing, CTFs and defensive research. Those tools ask you to confirm you are authorized before they run. ego is not for targeting people, for mass or unauthorized scanning, or for flooding or exploiting systems you have no permission to touch.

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
