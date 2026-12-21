# encoding-traps

The import script ran fine on the developer's Mac. On the
customer's Windows machine it died with `UnicodeDecodeError:
'cp1252' codec can't decode byte 0x9d`, and the export that did
not die opened in Excel as `JosÃ©,ZÃ¼rich` -- every accented
name doubled into two characters. Nothing in the code mentioned
an encoding at all. `open("customers.csv")` uses whatever the
locale says, which is UTF-8 on one machine and cp1252 (or cp936,
or cp932) on another, so the same file is different text
depending on where the code happens to run.

The quieter versions are worse, because they never raise.
`errors="ignore"` deletes the characters it cannot handle and
says nothing. `raw.decode("latin-1")` never fails, which feels
like robustness and is really mojibake with the error message
removed. `name.encode("ascii")` passes every test fixture and
crashes on the first customer actually called José. A UTF-8 CSV
read back with plain `utf-8` keeps Excel's BOM glued to the
first column name as `"\ufeffname"`, so `row["name"]` raises
KeyError on a file that looks perfect in an editor.

encoding-traps parses Python source with the standard library
`ast` module and flags the shapes that produce those bugs,
explaining in plain English what actually happens to the text
and what to do instead -- usually `encoding="utf-8"` spelled
out (or `utf-8-sig` where Excel and BOMs are involved), strict
errors while you still can, and `casefold()` /
`unicodedata.normalize()` where names are compared. Point it at
files, a directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never imports or executes the code it
scans.

It is a focused trap-finder, not a type checker or a linter. It
does not know your types or where your values came from; it
knows names and literal shapes. A variable called `raw_bytes`
gets byte rules, a variable called `x` mostly does not, and
`open(path, "rb")` and `encoding="utf8"` are left alone because
both are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/encoding-traps
encoding-traps imports.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/encoding-traps
cd encoding-traps
python3 -m encoding_traps imports.py
```

## What it looks like

There's a deliberately trap-laden customer import/export script
in `examples/`. Checking it (output trimmed) gives:

```console
$ encoding-traps examples/imports.py
...
examples/imports.py:23: warning open-no-encoding: open() in text mode without encoding= uses the locale encoding: utf-8 on most Linux/macOS machines, cp1252/cp936/cp932 on Windows, so the same file reads as different text -- or raises UnicodeDecodeError -- depending on where it runs. Pass encoding='utf-8' (or the file's real encoding) explicitly
...
examples/imports.py:29: error errors-ignore: errors='ignore' silently deletes every character the codec cannot handle: a name, a price, half an emoji -- gone, with no exception and no marker in the output, so the corruption is discovered downstream as missing data. Use strict (the default) while fixing the encoding, or 'replace' if a visible placeholder is genuinely acceptable
...
examples/imports.py:36: warning csv-utf8-bom: writing a .csv as plain 'utf-8': Excel on Windows assumes the local codepage when there is no BOM, so accented names open as mojibake ('José' -> 'JosÃ©'). If a human opens this in Excel, write encoding='utf-8-sig'; keep plain utf-8 only for machine consumers
...
examples/imports.py:43: warning encode-ascii: encoding as 'ascii' raises UnicodeEncodeError on the first non-ASCII character -- José, Łukasz, any emoji -- which is to say on real people's names, after passing every fixture. Encode as 'utf-8'; if a downstream system really is ASCII-only, decide explicitly what happens to those names instead of crashing
...
examples/imports.py:49: warning lower-instead-of-casefold: comparing with .lower() misses the cases casefold() exists for: German 'ß' lowercases to itself but casefolds to 'ss', so 'STRASSE'.lower() != 'straße'.lower() while the casefolded forms match, and Turkish dotted I behaves differently again -- use .casefold() on both sides when matching human text case-insensitively
...
examples/imports.py:51: warning missing-normalization: comparing filename to 'résumé.pdf' without unicodedata.normalize(): the same visible name exists as one code point (NFC, what Windows and most input produce) or as a letter plus combining accent (NFD, what macOS filenames use), and == calls those different strings -- normalize both sides to NFC before comparing names or filenames
...
encoding-traps: 1 file(s), 2 error(s), 26 warning(s), 0 info
```

## Usage

```bash
encoding-traps imports.py              # one file
encoding-traps a.py b.py               # several
encoding-traps src/                    # a directory: *.py, recursively
encoding-traps - < imports.py          # stdin
encoding-traps --format json imports.py  # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files. That
makes it easy to drop into CI or a pre-commit hook. A file that
does not parse is reported as a `syntax-error` finding rather
than silently skipped. Directory scans skip `.git`,
`__pycache__`, `venv`/`.venv` and friends.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `open-no-encoding` | warning | `open()` / `io.open()` / `gzip.open()` / `path.open()` in text mode without `encoding=`: the locale decides, utf-8 here and cp1252/cp936/cp932 on Windows. Binary modes, a variable mode, and `**kwargs` are left alone |
| `path-text-no-encoding` | warning | `Path.read_text()` / `write_text()` without `encoding=` -- same locale lottery, easier to miss because the call looks modern |
| `errors-ignore` | error | `errors="ignore"` on decode/encode/open: characters the codec cannot handle are silently deleted, no exception, no marker, discovered downstream as missing data |
| `errors-replace` | warning | `errors="replace"`: undecodable bytes become U+FFFD (or `?`), so a wrong-encoding bug becomes permanent mojibake in stored data instead of an error you would have caught |
| `decode-no-encoding` | warning | `raw_bytes.decode()`, `response.content.decode()`, `stream.read().decode()` with no encoding: utf-8 is assumed, and a cp1252 export raises on byte 0xe9 -- or worse, decodes to the wrong text. Name-based, so `x.decode()` is left alone |
| `decode-ascii` | warning | `decode("ascii")` on real input: the first byte above 127 -- an accented name, a smart quote, a BOM -- raises. ASCII byte literals and an explicit `errors=` are left alone |
| `encode-ascii` | warning | `name.encode("ascii")`: crashes on José, Łukasz, any emoji, after passing every fixture. ASCII string literals are left alone |
| `latin1-codec` | warning | `decode("latin-1")` / `cp1252` / `iso-8859-1` never fails, which is the trap: UTF-8 bytes become `JosÃ©` and get stored that way. Encoding to latin-1 crashes on anything outside Western Europe |
| `utf16-codec` | warning | `decode("utf-16")` / `encode("utf-16")` are BOM- and endianness-dependent, so the same code produces different bytes on different machines. `utf-16-le`/`-be` are left alone |
| `csv-utf8-bom` | warning | A `.csv` opened as plain `utf-8`: reading keeps Excel's BOM glued to the first header (`"\ufeffname"`, so `row["name"]` KeyErrors); writing leaves Excel to guess cp1252 and mojibake the names. `utf-8-sig` handles both |
| `csv-newline-missing` | warning | A `.csv` opened without `newline=""`, including a file handle tracked into `csv.writer`/`DictReader`: text mode translates newlines, so rows gain blank lines on Windows and quoted fields with newlines get mangled |
| `json-ensure-ascii` | warning | `json.dump(s)` with no `ensure_ascii=`: the default True turns names into `\uXXXX` escapes anything that is not a JSON parser sees raw. Also `ensure_ascii=False` written to a file opened without `encoding=`, which crashes on cp1252 machines for exactly the names it meant to preserve |
| `subprocess-text-no-encoding` | warning | `subprocess.run(..., text=True)` without `encoding=`: the child's output is decoded with the locale encoding, so a tool printing an accented filename mojibakes or raises inside `communicate()` |
| `locale-encoding-reliance` | warning | `locale.getpreferredencoding()` / `getdefaultlocale()`: asking the machine what encoding to use makes the same bytes different text per machine. Files and protocols have their own encoding; name it |
| `print-non-ascii` | warning | Printing a non-ASCII literal with no `sys.stdout.reconfigure()` in the file: a cp1252 Windows console or ASCII-locale redirect raises `UnicodeEncodeError` over a status line |
| `encode-decode-chain` | warning | `text.encode("utf-8").decode("latin-1")` and same-codec `decode().encode()` round-trips: pointless at best, a mojibake machine when the codecs differ. Genuine transcoding (decode utf-8, encode cp1252) is left alone |
| `str-of-bytes` | warning | `str(raw_bytes)` and f-string interpolation of bytes: you get the repr `"b'Jos\xc3\xa9'"`, wrapper and escapes baked in, stored and displayed as if it were the text. Decode instead |
| `encode-slice-truncation` | warning | `name.encode("utf-8")[:10]`: slicing encoded bytes can cut a multi-byte character in half, leaving a dangling lead byte the next decode rejects |
| `bytes-slice-decode` | warning | `raw_bytes[:100].decode()`: same cut-in-half character from the other direction. Decode first, then slice the text |
| `len-counts-codepoints` | warning | `byte_count = len(name)`, `len(name) > MAX_BYTES`: `len()` counts code points (`José` is 4, its UTF-8 is 5 bytes; an emoji is 1 and 4), so byte budgets checked this way overflow. `len(text.encode("utf-8"))` is the measure |
| `missing-normalization` | warning | `filename == "résumé.pdf"` with no `unicodedata.normalize()` in the file: NFC (Windows, most input) and NFD (macOS filenames) spell the same visible name with different code points, and `==` calls them different |
| `lower-instead-of-casefold` | warning | Comparing human text with `.lower()`: `ß` lowercases to itself but casefolds to `ss`, so `"STRASSE"` never matches `"straße"` this way. `code.lower() == "abc"` is left alone |
| `locale-blind-sort` | warning | `sorted(names)` / `names.sort()` with no `key=`: code-point order puts every accented letter after `Z` and matches no language your users read |
| `codecs-open` | warning | `codecs.open()`, a Python 2 leftover whose stream wrapper interacts badly with newline handling; plain `open(path, encoding="utf-8")` does the same job |
| `base64-str-input` | error | `base64.b64encode(name)`: it takes bytes, raises `TypeError` on str, and the quick fix is how the same text ends up base64-of-utf-8 in one place and base64-of-cp1252 in another. Encode explicitly first |
| `chr-ord-bytes` | warning | `"".join(chr(b) for b in data)`, `bytes(ord(c) for c in text)`: latin-1 conversion under another name -- UTF-8 bytes become `JosÃ©`, characters above U+00FF raise |
| `whole-file-decode` | warning | `Path(...).read_bytes().decode()`, `open(..., "rb").read().decode()`: the whole file in memory twice, one bad byte or BOM fails the entire read with no line context. Open in text mode and iterate |

## What it is not

It is not an encoding detector. It will not tell you what
encoding a given file or feed actually is, whether your
`utf-8-sig` choice is right for the spreadsheet your customer
really uses, or whether the names in your database are already
mojibake from last year's import. It finds the places where the
code lets the machine, the locale, or a forgiving codec decide
what the text is, and explains what that decision costs.

## Limitations

Honest ones, so you know where the edges are:

- It has no types and no dataflow. Rules key off names
  (`raw_bytes`, `filename`, `names`, ...) and literal shapes,
  so a payload in a variable called `x` slips past the
  name-based rules, and a hard-coded ASCII-only `name` still
  draws an `encode-ascii` finding. A finding is a prompt to
  show the guarantee, not a verdict that it is missing.
- Variable tracking is deliberately crude: a handle assigned
  `open(...)` anywhere in the file counts as that open when it
  reaches `csv.writer` or `json.dump`, with no scopes or
  branch analysis. Reusing one name for two files can produce
  a finding you have to dismiss by eye -- or hide one.
- Encodings named through variables or constants
  (`encoding=ENCODING`) are accepted as explicit and not
  second-guessed, even if the constant says `latin-1`. The
  codec rules only fire on literals.
- `print-non-ascii` and `missing-normalization` look at the
  whole file: one `reconfigure()` or `normalize()` anywhere
  silences them everywhere, including paths that never run it.
- It reads one file at a time and does not follow imports, so
  a wrapper that opens files with the right encoding three
  modules away is invisible. The flip side is also true: a
  helper that looks safe may not be the one being called.
- Only `*.py` files are picked up when scanning a directory.
  Templates, JavaScript and notebooks have to be extracted
  first -- or piped in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual encoding behavior -- what the bytes
really become, on which machine -- plus the fix. Rules that
would fire on ordinary string code that merely mentions text
will be asked to narrow themselves by name or shape first;
keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
