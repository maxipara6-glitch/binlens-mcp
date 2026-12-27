# Changelog

All notable changes to binlens-mcp are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `tests/test_util.py`: 10 unit tests for the shared helpers in `binlens_mcp.util`
  (`require_int`, `require_str`, `check_path_argument`, `hex_addr`, `read_cstring`, `unpack`,
  `require_range`, `open_binary`/`read_binary`, `entropy_from_counts`), covering bool rejection
  for integer arguments, inclusive bounds, PathLike/bytes/NUL paths, directory and missing-file
  errors, truncated binary reads and entropy of empty input.

### Fixed

- `ioc_extract` no longer strips a closing `)`, `]` or `}` from a URL when the URL opens it
  itself. Trailing punctuation and stray closers are still dropped, but a URL such as
  `https://en.wikipedia.org/wiki/Python_(programming_language)` that supplies its own `)`
  used to lose its final character and was reported broken. A closing bracket is now removed
  only while its opening partner is missing.
- YARA-lite `wide` + `nocase` string patterns now fold only complete ASCII UTF-16LE code
  units. The scan lowercased the raw bytes of the whole file and pattern, so bytes inside
  non-ASCII characters were folded too: pattern `"с"` (U+0441, bytes `41 04`) matched
  the unrelated U+0461 (`61 04`) and could miss real text, and mixed patterns such as U+0441
  followed by `A`/`a` behaved inconsistently. ASCII letters still match either case, and
  overlapping matches and the 1000-hit cap per pattern are unchanged.
- The regex safety scanner now catches overlapping non-ASCII bracket classes in adjacent
  heavy repeats. The fixed probe set only covered ASCII plus a few code points, so
  `[α-ω]+[β-ψ]+`, `[ω-ψ]+[α-ω]+` and `[Ѐ-я]+[А-џ]+` passed even though the classes share
  characters. Literals, decoded escapes and range edges from both classes are probed now,
  and disjoint pairs such as `[α-β]+[γ-δ]+` or `[А-Я]+[а-я]+` still compile.
- The regex safety scanner now tests real character membership for bracket classes and
  decodes single-character escapes before comparing adjacent heavy repeats. `[a-z]+[b-d]+$`,
  `b+[a-z]+$`, `b+[^a]+$` and `\x41+[A-Z]+$` used to pass because `b` is not a substring of
  `[a-z]` and `\x41` was read as three atoms; `a+[^a]+$`, `a+[^b]+$`, `[a-z]+[0-9]+$` and
  `[a-z]+[\u0400-\u04ff]+$` stay allowed because the classes do not share a character.
- The regex safety scanner now compares the shorthand classes `\w`, `\d`, `\s` (and their
  negations) with bracket classes and literal atoms when checking adjacent heavy repeats, so
  `\w+[\w]+`, `\d+[0-9]+`, `\w+[a-z]+$` and `\w+a+` are rejected like `\w+\w+`, while disjoint
  pairs such as `\d+[a-z]+`, `\w+[^\w]+` or `\W+\w+` still compile. `\w+\d+` is rejected too,
  since digits are word characters.
- YARA-lite string literals now match the raw byte for `\xNN` escapes at or above `0x80`
  (they were UTF-8 encoded as U+0080..U+00FF before, so `$a = "\x90"` never matched byte `90`).
  `wide`/`utf16le` on its own now searches UTF-16LE only unless `ascii` is also listed, matching
  YARA and the structured `wide: true, ascii: false` fields.
- `scan_yara_lite` and `binlens scan --rules` accept rule text that starts with a UTF-8 BOM,
  as written by Windows PowerShell 5.1 and some Windows editors.
- The regex safety scanner now recognises `{,n}` and `{,}` repetition counts. Python's `re`
  reads both as quantifiers (0 to n, 0 to unbounded), but the scanner only matched `{m,n}`
  with a minimum, so nested or unbounded patterns written that way (`(a+){,}`, `a{,999999}`)
  passed validation and compiled. They are rejected like `(a+)+` now.

## [0.1.0] - 2026-12-25

First public release: static binary triage for coding agents over MCP, plus a matching CLI.

### Added

- **MCP server** (`binlens serve`): newline-delimited JSON-RPC 2.0 over stdio with the `initialize`
  handshake, `ping`, `tools/list`, and `tools/call`. Tool definitions carry read-only annotations,
  and expected failures come back as structured tool errors (`isError: true`) instead of tracebacks.
- **MCP tools and matching CLI commands**:
  - `triage` - format, headers, sections, hashes, and an import-hash summary.
  - `strings` - printable ASCII and/or UTF-16LE strings with offsets, minimum length, and optional
    regex filter.
  - `imports` - format-appropriate import, export, library, and relocation information.
  - `entropy_map` - per-block Shannon entropy profile with the highest-entropy peaks.
  - `ioc_extract` - URLs, IPv4 addresses, domains, registry keys, email addresses, and file paths.
  - `diff` (`diff_binaries`) - header, section-name, and import comparison of two binaries with an
    overall similarity score.
  - `hexdump` - bounded hex and ASCII dump of any byte range.
  - `scan_yara_lite` - dependency-free YARA-lite engine that matches literal strings
    (`nocase`, `ascii`, `wide`/`utf16le`) and Python regular expressions against raw bytes, with
    `any/all/none of them`, `N of them`, and boolean conditions, returning byte offsets and hits.
  - `disasm` - disassembly around a symbol or offset using optional `capstone`; returns a clear
    structured error when capstone is not installed.
- **Parsers** (pure Python, standard library only):
  - PE/COFF (PE32 and PE32+) with DOS, COFF, and optional headers, data directories, section table,
    imports, exports including forwarders, and a resource-tree summary.
  - ELF (32/64-bit, little or big endian) with program and section headers, dynamic symbols,
    `DT_NEEDED`/`DT_SONAME`/`RPATH`/`RUNPATH`, and relocation sections.
  - Mach-O (thin 32/64-bit either endianness, plus fat/universal headers with slice table and
    first-slice detail) with segments, sections, `LC_MAIN`, dylibs, and symbol imports/exports.
- **Rule packs** in `rules/` with 65 rules: `packers.json` (16), `crypto-constants.json` (6),
  `suspicious-apis.json` (15), `network-indicators.json` (10), and `ransomware-notes.json` (18).
  `rules/README.md` documents the JSON pack schema, matching semantics, cluster tags, and how to
  translate packs for `scan_yara_lite`.
- **CLI**: `binlens` with `triage`, `strings`, `imports`, `entropy`, `ioc`, `diff`, `hexdump`,
  `disasm`, `scan`, and `serve` subcommands, human-readable or `--json` output, and `--version`.
- **Project documentation and templates**: `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor
  Covenant 2.1), `CHANGELOG.md`, GitHub issue forms for bug reports, feature requests, and rule
  pack issues or proposals, and a pull request template.
- **Test fixtures**: a generator for synthetic minimal PE, ELF, and Mach-O samples so tests never
  depend on real malware.

### Security

- Samples are opened read-only as regular files and only parsed as bytes; nothing is executed,
  loaded, or written.
- Parsers use bounded table and entry limits and raise structured errors on malformed or truncated
  input; the rule scanner caps rules, patterns, hits per pattern, and preview length.
- Runtime has no third-party dependencies; `capstone` is optional and used only for `disasm`.
