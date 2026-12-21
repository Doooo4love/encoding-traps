"""Scan Python for text encoding mistakes that mojibake elsewhere.

The import script ran fine on the developer's Mac. On the
customer's Windows machine it died with ``UnicodeDecodeError:
'cp1252' codec can't decode byte 0x9d``, and the export that did
not die opened in Excel as ``JosÃ©,ZÃ¼rich`` -- every accented
name doubled into two characters. Nothing in the code mentioned
an encoding at all: ``open("customers.csv")`` uses whatever the
locale says, which is UTF-8 on one machine and cp1252 (or cp936,
or cp932) on another. The same file is different text depending
on where the code happens to run.

That is the family this tool hunts. ``errors="ignore"`` deletes
the characters it cannot handle and says nothing.
``name.encode("ascii")`` works for every test fixture and crashes
on the first customer actually called José. ``raw.decode(
"latin-1")`` never raises, which feels like robustness and is
really just mojibake with the error message removed. A UTF-8 CSV
written for Excel needs a BOM or Excel guesses cp1252; a UTF-8
CSV read back with plain ``utf-8`` keeps that BOM glued to the
first column name as ``"\\ufeffname"``, so ``row["name"]`` raises
KeyError on a file that looks perfect in an editor.

encoding-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs,
explaining in plain English what actually happens to the text
and what to do instead -- usually ``encoding="utf-8"`` spelled
out (or ``utf-8-sig`` where Excel and BOMs are involved), strict
errors while you still can, and ``casefold()`` /
``unicodedata.normalize()`` where names are compared. It never
imports or executes the code it scans, and it only knows what
names and literal shapes tell it: a variable called ``raw_bytes``
gets byte rules, a variable called ``x`` mostly does not.
Standard library only, Python 3.9+.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error" or "warning"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Most rules key off names, because the same
# .decode() that is a guess for a network payload is a fact for
# bytes you encoded yourself two lines up.
# ------------------------------------------------------------------

RAW_TOKENS = {"raw", "body", "payload", "content", "blob",
              "chunk", "bytes", "byte", "data", "response",
              "message", "packet", "buffer", "buf"}
NAME_TOKENS = {"name", "user", "username", "title", "text",
               "word", "city", "country", "author", "customer",
               "filename", "file", "path", "label", "string",
               "str", "message", "address", "email"}
PATH_TOKENS = {"path", "filepath", "file", "filename", "p",
               "target", "destination", "source"}
SORT_TOKENS = {"name", "user", "username", "city", "country",
               "title", "author", "customer", "word", "label"}
BYTE_TOKENS = {"byte", "bytes", "octet", "octets"}
BASE64_ENCODE = {"b64encode", "urlsafe_b64encode",
                 "standard_b64encode", "b32encode", "b16encode",
                 "a85encode", "b85encode", "encodebytes"}
CSV_CALLS = {"writer", "reader", "DictWriter", "DictReader"}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".mypy_cache", ".pytest_cache"}


def _tokens(name):
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    out = []
    for tok in re.split(r"[^A-Za-z]+", parts):
        tok = tok.lower()
        if not tok:
            continue
        if tok.endswith("ies") and len(tok) > 3:
            tok = tok[:-3] + "y"
        elif tok.endswith("s") and len(tok) > 3:
            tok = tok[:-1]
        out.append(tok)
    return out


def _has_token(name, tokens):
    return bool(name) and any(t in tokens for t in _tokens(name))


def _norm_codec(name):
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


# ------------------------------------------------------------------
# Small AST helpers.
# ------------------------------------------------------------------

def _str_literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _bytes_literal(node):
    if isinstance(node, ast.Constant) and \
            isinstance(node.value, (bytes, bytearray)):
        return node.value
    return None


def _call_name(node):
    """'open', 'json.dump', 'subprocess.run', ... or ''."""
    if not isinstance(node, ast.Call):
        return ""
    parts = []
    func = node.func
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
        return ".".join(reversed(parts))
    return parts[0] if parts else ""


def _short_name(node):
    return _call_name(node).rsplit(".", 1)[-1]


def _expr_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        key = node.slice
        if isinstance(key, ast.Constant) and \
                isinstance(key.value, str):
            return key.value
    return None


def _keyword(node, name):
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _has_star_kwargs(node):
    return any(k.arg is None for k in node.keywords)


def _is_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _non_ascii(text):
    return any(ord(c) > 127 for c in text or "")


def _receiver(node):
    """The object a method call is made on, or None."""
    if isinstance(node, ast.Call) and \
            isinstance(node.func, ast.Attribute):
        return node.func.value
    return None


class _Scanner(ast.NodeVisitor):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []  # type: List[Finding]
        self.parents = {}   # type: Dict[int, ast.AST]
        self.open_vars = {}       # name -> open(...) call node
        self.encode_vars = set()  # type: Set[str]
        self.has_reconfigure = False
        self.has_normalize = False
        self._seen = set()

    # -- plumbing -------------------------------------------------

    def add(self, node, severity, code, message):
        line = getattr(node, "lineno", 1) or 1
        key = (line, code, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(
            Finding(self.filename, line, severity, code, message))

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            line = exc.lineno or 1
            self.findings.append(Finding(
                self.filename, line, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned -- fix the syntax error and re-run; "
                "a file the tool cannot read is reported, never "
                "silently skipped" % (exc.msg or "syntax error")))
            return self.findings
        except ValueError as exc:
            self.findings.append(Finding(
                self.filename, 1, "error", "syntax-error",
                "this file does not parse (%s), so nothing in it "
                "was scanned" % exc))
            return self.findings
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
        self._prescan(tree)
        self.visit(tree)
        self.findings.sort(
            key=lambda f: (f.line, SEVERITY_RANK[f.severity],
                           f.code))
        return self.findings

    def _prescan(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                short = _short_name(node)
                if short == "reconfigure":
                    self.has_reconfigure = True
                if short == "normalize":
                    self.has_normalize = True
            if isinstance(node, ast.With):
                for item in node.items:
                    if isinstance(item.context_expr, ast.Call) and \
                            _short_name(item.context_expr) == "open" \
                            and isinstance(item.optional_vars,
                                           ast.Name):
                        self.open_vars[item.optional_vars.id] = \
                            item.context_expr
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if not isinstance(value, ast.Call):
                    continue
                targets = node.targets if isinstance(
                    node, ast.Assign) else [node.target]
                for target in targets:
                    if not isinstance(target, ast.Name):
                        continue
                    if _short_name(value) == "open":
                        self.open_vars[target.id] = value
                    if _short_name(value) == "encode":
                        self.encode_vars.add(target.id)

    # -- shared shape questions ------------------------------------

    def _open_mode(self, node):
        """Literal mode of an open()-like call, '' if default,
        None if it cannot be known statically."""
        mode_node = None
        if len(node.args) >= 2:
            mode_node = node.args[1]
        kw = _keyword(node, "mode")
        if kw is not None:
            mode_node = kw
        if mode_node is None:
            return ""
        return _str_literal(mode_node)

    def _open_filename(self, node):
        if node.args:
            return _str_literal(node.args[0])
        return None

    def _encoding_arg(self, node, positional=0):
        """The encoding= value node of a call, or None. For
        decode/encode/read_text the encoding may be positional."""
        kw = _keyword(node, "encoding")
        if kw is not None:
            return kw
        if positional and len(node.args) >= positional:
            return node.args[positional - 1]
        return None

    def _errors_arg(self, node, positional=0):
        kw = _keyword(node, "errors")
        if kw is not None:
            return kw
        if positional and len(node.args) >= positional:
            return node.args[positional - 1]
        return None

    # -- calls ------------------------------------------------------

    def visit_Call(self, node):
        name = _call_name(node)
        short = name.rsplit(".", 1)[-1]
        receiver = _receiver(node)

        self._check_errors(node, short)
        self._check_codec_literals(node, short)

        if name in ("open", "io.open", "gzip.open", "bz2.open",
                    "lzma.open") or (
                short == "open" and receiver is not None
                and _has_token(_expr_name(receiver) or "",
                               PATH_TOKENS)
                and not name.startswith("codecs")):
            self._check_open(node, name)
        if name == "codecs.open":
            self.add(
                node, "warning", "codecs-open",
                "codecs.open() is a Python 2 leftover: it wraps "
                "the file in a stream reader/writer that is "
                "slower, interacts badly with newline handling, "
                "and hides the encoding in a positional argument "
                "reviewers skim past -- plain open(path, "
                "encoding='utf-8') does the same job, and "
                "io.TextIOWrapper covers the stream case")
            self._check_open(node, name)
        if short in ("read_text", "write_text") and \
                receiver is not None:
            self._check_path_text(node, short)
        if short in ("decode", "encode") and receiver is not None:
            self._check_encode_decode(node, short, receiver)
        if name in ("json.dump", "json.dumps") or (
                short in ("dump", "dumps")
                and _keyword(node, "ensure_ascii") is not None):
            self._check_json(node, short)
        if name.startswith("subprocess.") or short == "Popen":
            self._check_subprocess(node)
        if name in ("locale.getpreferredencoding",
                    "locale.getdefaultlocale"):
            self.add(
                node, "warning", "locale-encoding-reliance",
                "%s() asks the machine what encoding to use, so "
                "the answer is utf-8 on your laptop, cp1252 on a "
                "customer's Windows box and cp936 on another -- "
                "the same bytes become different text per "
                "machine, and a file written one place mojibakes "
                "in the other. Files and protocols have their "
                "own encoding; name it ('utf-8') instead of "
                "inheriting the locale's" % name)
        if short == "print" and not self.has_reconfigure:
            self._check_print(node)
        if short == "str" and node.args:
            self._check_str_of_bytes(node, node.args[0])
        if short in BASE64_ENCODE and node.args:
            self._check_base64(node, short)
        if short in CSV_CALLS and name.split(".")[0] in (
                "csv", ""):
            self._check_csv_file_arg(node)
        if short == "join" and receiver is not None and \
                _str_literal(receiver) is not None:
            self._check_chr_join(node)
        if short == "bytes" and node.args:
            self._check_bytes_ord(node)
        if short == "sorted":
            self._check_sort(node, node.args[0] if node.args
                             else None)
        if short == "sort" and receiver is not None:
            self._check_sort(node, receiver)
        self.generic_visit(node)

    # -- errors= and codec literals, wherever they appear -----------

    def _check_errors(self, node, short):
        positional = 2 if short in ("decode", "encode") else 0
        errors = self._errors_arg(node, positional)
        value = _str_literal(errors) if errors is not None else None
        if value == "ignore":
            self.add(
                node, "error", "errors-ignore",
                "errors='ignore' silently deletes every "
                "character the codec cannot handle: a name, a "
                "price, half an emoji -- gone, with no exception "
                "and no marker in the output, so the corruption "
                "is discovered downstream as missing data. Use "
                "strict (the default) while fixing the encoding, "
                "or 'replace' if a visible placeholder is "
                "genuinely acceptable")
        elif value == "replace":
            self.add(
                node, "warning", "errors-replace",
                "errors='replace' turns every undecodable byte "
                "into U+FFFD (or '?' when encoding): the program "
                "survives, but the original text is destroyed "
                "and a wrong-encoding bug becomes permanent "
                "mojibake in stored data instead of an error "
                "you would have caught. Keep strict for data "
                "you store; reserve 'replace' for display-only "
                "paths like logs")

    def _codec_of(self, node, short):
        """Literal codec named by this call, or None."""
        if short in ("decode", "encode"):
            arg = self._encoding_arg(node, positional=1)
        elif short in ("read_text", "write_text"):
            arg = self._encoding_arg(
                node, positional=1 if short == "read_text" else 2)
        else:
            arg = self._encoding_arg(node)
        return _str_literal(arg) if arg is not None else None

    def _check_codec_literals(self, node, short):
        codec = self._codec_of(node, short)
        if codec is None:
            return
        norm = _norm_codec(codec)
        receiver = _receiver(node)
        if norm in ("latin1", "iso88591", "cp1252", "windows1252"):
            if short == "encode" and receiver is not None:
                lit = _str_literal(receiver)
                if lit is not None and not _non_ascii(lit):
                    return
                self.add(
                    node, "warning", "latin1-codec",
                    "encoding to %r only covers Western European "
                    "characters: the first name with a character "
                    "outside it (Ł, ğ, anything CJK, any emoji) "
                    "raises UnicodeEncodeError, usually in "
                    "production on real customer data -- encode "
                    "as 'utf-8' unless a legacy format truly "
                    "demands %s" % (codec, codec))
            else:
                self.add(
                    node, "warning", "latin1-codec",
                    "%r decoding never fails -- every byte maps "
                    "to some character -- which is exactly the "
                    "trap: UTF-8 bytes decoded as %s do not "
                    "raise, they become mojibake ('José' arrives "
                    "as 'JosÃ©') and get stored that way. If the "
                    "bytes are really %s, say so in a comment; "
                    "otherwise decode as 'utf-8' and let strict "
                    "errors tell you when you are wrong"
                    % (codec, codec, codec))
        elif norm in ("utf16", "utf32"):
            self.add(
                node, "warning", "utf16-codec",
                "%r is BOM-dependent: decoding expects a byte "
                "order mark and guesses little-endian without "
                "one, encoding writes a BOM and uses native "
                "endianness, so the same code produces different "
                "bytes on different machines and a BOM-less "
                "file from another tool decodes as CJK-looking "
                "garbage -- name the exact form ('utf-16-le' / "
                "'utf-16-be') or, for anything you control, "
                "use 'utf-8'" % codec)

    # -- open() and friends -------------------------------------------

    def _check_open(self, node, name):
        mode = self._open_mode(node)
        if mode is None or "b" in mode:
            return
        if _has_star_kwargs(node):
            return
        encoding = self._encoding_arg(node)
        filename = self._open_filename(node)
        is_csv = bool(filename) and filename.lower().endswith(
            ".csv")
        if encoding is None:
            self.add(
                node, "warning", "open-no-encoding",
                "%s() in text mode without encoding= uses the "
                "locale encoding: utf-8 on most Linux/macOS "
                "machines, cp1252/cp936/cp932 on Windows, so "
                "the same file reads as different text -- or "
                "raises UnicodeDecodeError -- depending on "
                "where it runs. Pass encoding='utf-8' (or the "
                "file's real encoding) explicitly" % name)
        elif is_csv:
            codec = _str_literal(encoding)
            if codec is not None and _norm_codec(codec) == "utf8":
                if any(c in mode for c in "wax"):
                    self.add(
                        node, "warning", "csv-utf8-bom",
                        "writing a .csv as plain 'utf-8': Excel "
                        "on Windows assumes the local codepage "
                        "when there is no BOM, so accented names "
                        "open as mojibake ('José' -> 'JosÃ©'). "
                        "If a human opens this in Excel, write "
                        "encoding='utf-8-sig'; keep plain utf-8 "
                        "only for machine consumers")
                else:
                    self.add(
                        node, "warning", "csv-utf8-bom",
                        "reading a .csv as plain 'utf-8': if the "
                        "file came from Excel it starts with a "
                        "BOM, which utf-8 keeps glued to the "
                        "first header as '\\ufeffname', so "
                        "row['name'] raises KeyError on a file "
                        "that looks fine in an editor. "
                        "encoding='utf-8-sig' strips the BOM "
                        "when present and reads plain utf-8 "
                        "unchanged")
        if is_csv and _keyword(node, "newline") is None:
            self._csv_newline_finding(node)

    def _csv_newline_finding(self, node):
        self.add(
            node, "warning", "csv-newline-missing",
            "opening a .csv without newline='': text mode "
            "translates newlines on the way in and out, so the "
            "csv module's own \\r\\n row endings become \\r\\r\\n "
            "on Windows (blank lines between rows in Excel) "
            "and quoted fields containing newlines get mangled "
            "on read. The csv docs ask for open(..., "
            "newline='') so the module sees the file exactly "
            "as written")

    def _check_csv_file_arg(self, node):
        if not node.args:
            return
        arg = node.args[0]
        open_node = None
        if isinstance(arg, ast.Name):
            open_node = self.open_vars.get(arg.id)
        elif isinstance(arg, ast.Call) and \
                _short_name(arg) == "open":
            open_node = arg
        if open_node is None:
            return
        mode = self._open_mode(open_node)
        if mode is None or "b" in mode:
            return
        if _keyword(open_node, "newline") is None:
            self._csv_newline_finding(open_node)

    def _check_path_text(self, node, short):
        if _has_star_kwargs(node):
            return
        positional = 1 if short == "read_text" else 2
        if self._encoding_arg(node, positional=positional) \
                is not None:
            return
        verb = "reads" if short == "read_text" else "writes"
        self.add(
            node, "warning", "path-text-no-encoding",
            "%s() without encoding= %s with the locale "
            "encoding -- utf-8 here, cp1252 on a Windows "
            "machine -- so the same path holds different text "
            "depending on who runs it, and non-ASCII content "
            "can raise UnicodeDecodeError there while passing "
            "every test here. Pass encoding='utf-8'"
            % (short, verb))

    # -- encode / decode ----------------------------------------------

    def _check_encode_decode(self, node, short, receiver):
        codec = self._codec_of(node, short)
        norm = _norm_codec(codec) if codec else ""
        errors = self._errors_arg(node, positional=2)
        errors_lit = _str_literal(errors) if errors is not None \
            else None

        # encode().decode() / decode().encode() chains.
        if isinstance(receiver, ast.Call) and \
                _short_name(receiver) in ("encode", "decode"):
            inner = _short_name(receiver)
            if inner != short:
                inner_codec = self._codec_of(receiver, inner)
                if inner == "encode" or (
                        _norm_codec(inner_codec or "utf-8")
                        == (norm or "utf-8")):
                    self.add(
                        node, "warning", "encode-decode-chain",
                        "%s().%s() round-trips through bytes for "
                        "no reason, and if the two codecs differ "
                        "it is a mojibake machine: text encoded "
                        "as utf-8 and decoded as latin-1 turns "
                        "'José' into 'JosÃ©' without raising. If "
                        "you meant to transcode, decode the "
                        "original bytes once with their real "
                        "encoding; if you meant to validate, "
                        "say so" % (inner, short))
                    return

        # Whole-file reads decoded in one gulp.
        if short == "decode" and isinstance(receiver, ast.Call) \
                and _short_name(receiver) in ("read", "read_bytes"):
            inner_recv = _receiver(receiver)
            binary_open = (
                isinstance(inner_recv, ast.Call)
                and _short_name(inner_recv) == "open"
                and "b" in (self._open_mode(inner_recv) or ""))
            if _short_name(receiver) == "read_bytes" or binary_open:
                self.add(
                    node, "warning", "whole-file-decode",
                    "reading the whole file as bytes and "
                    "decoding it in one call: the entire file "
                    "lives in memory twice, a BOM or a stray "
                    "invalid byte fails the whole read at once "
                    "with no line context, and incremental "
                    "decoding never gets a chance -- open in "
                    "text mode with encoding='utf-8-sig' (or "
                    "'utf-8') and iterate, or stream through "
                    "codecs.iterdecode for large inputs")
                return

        if norm in ("ascii", "usascii") and errors_lit is None:
            if short == "decode":
                lit = _bytes_literal(receiver)
                if lit is not None and all(b < 128 for b in lit):
                    return
                self.add(
                    node, "warning", "decode-ascii",
                    "decoding as 'ascii' raises "
                    "UnicodeDecodeError on the first byte above "
                    "127 -- an accented name, a smart quote "
                    "pasted from Word, a BOM -- so it works on "
                    "test data and dies on real input. Decode "
                    "as 'utf-8' (with 'utf-8-sig' if a BOM is "
                    "possible) unless the format truly "
                    "guarantees ASCII")
            else:
                lit = _str_literal(receiver)
                if lit is not None and not _non_ascii(lit):
                    return
                self.add(
                    node, "warning", "encode-ascii",
                    "encoding as 'ascii' raises "
                    "UnicodeEncodeError on the first non-ASCII "
                    "character -- José, Łukasz, any emoji -- "
                    "which is to say on real people's names, "
                    "after passing every fixture. Encode as "
                    "'utf-8'; if a downstream system really is "
                    "ASCII-only, decide explicitly what happens "
                    "to those names instead of crashing")
            return

        if short == "decode" and codec is None and \
                not _has_star_kwargs(node):
            recv_name = _expr_name(receiver)
            read_call = isinstance(receiver, ast.Call) and \
                _short_name(receiver) in ("read", "recv",
                                          "readline")
            if read_call or (recv_name and _has_token(
                    recv_name, RAW_TOKENS)):
                label = recv_name or "bytes from a stream"
                self.add(
                    node, "warning", "decode-no-encoding",
                    "%s.decode() with no encoding assumes "
                    "utf-8: fine until the payload is a Windows "
                    "cp1252 export or a latin-1 feed, when it "
                    "raises UnicodeDecodeError on byte 0xe9 or "
                    "similar -- or worse, succeeds on bytes "
                    "that happen to be valid utf-8 for the "
                    "wrong text. Name the encoding the sender "
                    "actually used: decode('utf-8')" % label)

        # Slicing bytes and then decoding the slice.
        if short == "decode" and isinstance(receiver,
                                            ast.Subscript) and \
                isinstance(receiver.slice, ast.Slice):
            self.add(
                node, "warning", "bytes-slice-decode",
                "slicing bytes and decoding the slice can cut "
                "a multi-byte UTF-8 character in half: the "
                "truncated tail raises UnicodeDecodeError (or, "
                "with errors='ignore', silently loses the "
                "character). Decode first and slice the text, "
                "or slice on a character boundary with an "
                "incremental decoder")

    # -- json, subprocess, print, str(bytes), base64 ------------------

    def _check_json(self, node, short):
        ensure = _keyword(node, "ensure_ascii")
        if ensure is None:
            self.add(
                node, "warning", "json-ensure-ascii",
                "json.%s() without ensure_ascii= defaults to "
                "True, so every non-ASCII character is written "
                "as a \\uXXXX escape: valid JSON, but names "
                "become unreadable ('Jos\\u00e9'), files grow, "
                "and anything that is not a real JSON parser "
                "(a spreadsheet, a grep, a human) sees the "
                "escapes. Pass ensure_ascii=False and write "
                "the file as utf-8, or ensure_ascii=True to "
                "say the escaping is deliberate" % short)
        elif _is_false(ensure) and short == "dump" and \
                len(node.args) >= 2:
            target = node.args[1]
            open_node = None
            if isinstance(target, ast.Call) and \
                    _short_name(target) == "open":
                open_node = target
            elif isinstance(target, ast.Name):
                open_node = self.open_vars.get(target.id)
            if open_node is not None and \
                    self._encoding_arg(open_node) is None and \
                    "b" not in (self._open_mode(open_node) or ""):
                self.add(
                    node, "warning", "json-ensure-ascii",
                    "json.dump(ensure_ascii=False) writes real "
                    "non-ASCII characters into a file opened "
                    "without encoding=: on a cp1252 machine "
                    "that write raises UnicodeEncodeError (or "
                    "mojibakes) for exactly the names "
                    "ensure_ascii=False was meant to preserve "
                    "-- open the file with encoding='utf-8'")

    def _check_subprocess(self, node):
        if _has_star_kwargs(node):
            return
        text_mode = _is_true(_keyword(node, "text")) or _is_true(
            _keyword(node, "universal_newlines"))
        if text_mode and _keyword(node, "encoding") is None:
            self.add(
                node, "warning", "subprocess-text-no-encoding",
                "subprocess text mode without encoding= decodes "
                "the child's output with the locale encoding: "
                "utf-8 here, cp1252 on Windows, so a tool that "
                "prints a filename with an accent either "
                "mojibakes or raises UnicodeDecodeError inside "
                "communicate(). Pass encoding='utf-8' (and "
                "errors= if the tool's output is not "
                "trustworthy) to match what the child emits")

    def _check_print(self, node):
        for arg in node.args:
            lit = _str_literal(arg)
            texts = [lit] if lit else []
            if isinstance(arg, ast.JoinedStr):
                texts = [v.value for v in arg.values
                         if isinstance(v, ast.Constant)
                         and isinstance(v.value, str)]
            if any(_non_ascii(t) for t in texts):
                self.add(
                    node, "warning", "print-non-ascii",
                    "printing non-ASCII text with no "
                    "sys.stdout.reconfigure() in this file: on "
                    "a Windows console still using cp1252 (or a "
                    "redirected stream with an ASCII locale) "
                    "this raises UnicodeEncodeError and takes "
                    "the program down over a status line -- "
                    "reconfigure stdout to utf-8 at startup, "
                    "or keep console output ASCII")
                return

    def _check_str_of_bytes(self, node, arg):
        lit = _bytes_literal(arg)
        name = _expr_name(arg)
        if lit is not None or (name and _has_token(
                name, {"byte", "bytearray"})):
            label = name or "a bytes literal"
            self.add(
                node, "warning", "str-of-bytes",
                "str(%s) does not decode bytes, it reprs them: "
                "you get the string \"b'Jos\\xc3\\xa9'\" -- "
                "with the b'' wrapper and backslash escapes "
                "baked in -- which then gets stored, compared "
                "and displayed as if it were the text. Use "
                "%s.decode('utf-8') to get the actual string"
                % (label, label))

    def _check_base64(self, node, short):
        arg = node.args[0]
        if isinstance(arg, ast.Call) and \
                _short_name(arg) == "encode":
            return
        lit = _str_literal(arg)
        name = _expr_name(arg)
        if lit is not None or isinstance(arg, ast.JoinedStr) or \
                (name and _has_token(name, NAME_TOKENS)
                 and not _has_token(name, BYTE_TOKENS)):
            label = name or "a str"
            self.add(
                node, "error", "base64-str-input",
                "base64.%s() takes bytes, not str: passing %s "
                "raises TypeError, and the usual quick fix of "
                "encoding with whatever is handy is how the "
                "same text ends up base64-of-utf-8 in one "
                "place and base64-of-cp1252 in another -- "
                "encode explicitly first: %s(text.encode("
                "'utf-8'))" % (short, label, short))

    def _check_chr_join(self, node):
        if not node.args:
            return
        arg = node.args[0]
        shape = False
        if isinstance(arg, ast.GeneratorExp) and isinstance(
                arg.elt, ast.Call) and \
                _short_name(arg.elt) == "chr":
            shape = True
        if isinstance(arg, ast.Call) and \
                _short_name(arg) == "map" and arg.args and \
                _expr_name(arg.args[0]) == "chr":
            shape = True
        if shape:
            self.add(
                node, "warning", "chr-ord-bytes",
                "building a string with chr() over bytes "
                "treats each byte as a code point, which is "
                "latin-1 decoding under another name: UTF-8 "
                "bytes for 'José' become 'JosÃ©' and nothing "
                "raises. Decode the bytes with their real "
                "encoding -- data.decode('utf-8') -- instead "
                "of mapping bytes to characters by hand")

    def _check_bytes_ord(self, node):
        arg = node.args[0]
        if isinstance(arg, ast.GeneratorExp) and isinstance(
                arg.elt, ast.Call) and \
                _short_name(arg.elt) == "ord":
            self.add(
                node, "warning", "chr-ord-bytes",
                "bytes(ord(c) for c in text) treats code "
                "points as bytes, which is latin-1 encoding "
                "under another name: it raises ValueError on "
                "any character above U+00FF and produces "
                "single-byte mojibake for the rest -- use "
                "text.encode('utf-8')")

    def _check_sort(self, node, arg):
        if arg is None or _keyword(node, "key") is not None:
            return
        name = _expr_name(arg)
        if name and _has_token(name, SORT_TOKENS):
            self.add(
                node, "warning", "locale-blind-sort",
                "sorting %s with no key= sorts by code point: "
                "every accented letter lands after 'Z' "
                "('Zürich' after 'Zurich' is luck; 'Århus' "
                "sorts after 'Zebra'), capitals separate from "
                "lowercase, and the order matches no language "
                "your users read -- sort with a key such as "
                "str.casefold for a rough order, or a real "
                "locale collation (locale.strxfrm / PyICU) "
                "for names people browse" % name)

    # -- comparisons, assignments, subscripts, f-strings ---------------

    def visit_Compare(self, node):
        operands = [node.left] + list(node.comparators)
        for op, left, right in zip(node.ops, operands,
                                   operands[1:]):
            self._check_compare_pair(node, op, left, right)
        self.generic_visit(node)

    def _lower_receiver_name(self, node):
        if isinstance(node, ast.Call) and \
                _short_name(node) == "lower":
            recv = _receiver(node)
            return _expr_name(recv) if recv is not None else None
        return None

    def _check_compare_pair(self, node, op, left, right):
        # len(text) against a byte budget.
        for a, b in ((left, right), (right, left)):
            if isinstance(a, ast.Call) and \
                    _short_name(a) == "len" and a.args and \
                    not (isinstance(a.args[0], ast.Call)
                         and _short_name(a.args[0]) == "encode"):
                other = _expr_name(b)
                if other and _has_token(other, BYTE_TOKENS):
                    self.add(
                        node, "warning", "len-counts-codepoints",
                        "len() counts code points, not bytes: "
                        "'José' has len 4 and 5 UTF-8 bytes, an "
                        "emoji has len 1 and 4 bytes, so "
                        "checking len() against %s lets text "
                        "through that overflows the byte budget "
                        "(a database column, a protocol field) "
                        "-- measure len(text.encode('utf-8'))"
                        % other)
                    return
        if not isinstance(op, (ast.Eq, ast.NotEq, ast.In,
                               ast.NotIn)):
            return
        # .lower() comparisons of human text.
        lower_names = [self._lower_receiver_name(left),
                       self._lower_receiver_name(right)]
        if any(n is not None for n in lower_names):
            lits = [_str_literal(left), _str_literal(right)]
            human = any(n and _has_token(n, NAME_TOKENS)
                        for n in lower_names)
            if human or any(_non_ascii(t) for t in lits) or \
                    all(n is not None for n in lower_names):
                self.add(
                    node, "warning", "lower-instead-of-casefold",
                    "comparing with .lower() misses the cases "
                    "casefold() exists for: German 'ß' lowercases "
                    "to itself but casefolds to 'ss', so "
                    "'STRASSE'.lower() != 'straße'.lower() while "
                    "the casefolded forms match, and Turkish "
                    "dotted I behaves differently again -- use "
                    ".casefold() on both sides when matching "
                    "human text case-insensitively")
                return
        # Name/filename equality against non-ASCII, unnormalized.
        if self.has_normalize:
            return
        for a, b in ((left, right), (right, left)):
            lit = _str_literal(b)
            name = _expr_name(a)
            if lit and _non_ascii(lit) and name and _has_token(
                    name, NAME_TOKENS):
                self.add(
                    node, "warning", "missing-normalization",
                    "comparing %s to %r without "
                    "unicodedata.normalize(): the same visible "
                    "name exists as one code point (NFC, what "
                    "Windows and most input produce) or as a "
                    "letter plus combining accent (NFD, what "
                    "macOS filenames use), and == calls those "
                    "different strings -- normalize both sides "
                    "to NFC before comparing names or filenames"
                    % (name, lit))
                return

    def visit_Assign(self, node):
        value = node.value
        if isinstance(value, ast.Call) and \
                _short_name(value) == "len" and value.args and \
                not (isinstance(value.args[0], ast.Call)
                     and _short_name(value.args[0]) == "encode"):
            for target in node.targets:
                name = _expr_name(target)
                if name and _has_token(name, BYTE_TOKENS):
                    self.add(
                        node, "warning", "len-counts-codepoints",
                        "%s = len(...) counts code points, not "
                        "bytes: 'José' has len 4 and 5 UTF-8 "
                        "bytes, an emoji has len 1 and 4 bytes, "
                        "so anything sized or truncated by this "
                        "number is wrong for non-ASCII text -- "
                        "use len(text.encode('utf-8'))" % name)
        self.generic_visit(node)

    def visit_Subscript(self, node):
        if isinstance(node.slice, ast.Slice):
            value = node.value
            encoded = isinstance(value, ast.Call) and \
                _short_name(value) == "encode"
            name = _expr_name(value)
            if encoded or (name and name in self.encode_vars):
                self.add(
                    node, "warning", "encode-slice-truncation",
                    "slicing encoded bytes to a length can cut "
                    "a multi-byte UTF-8 character in half, "
                    "leaving a dangling lead byte that the "
                    "next decode rejects (or 'ignore' silently "
                    "drops) -- truncate the text first, or "
                    "encode and then back off to a character "
                    "boundary before storing or sending")
        self.generic_visit(node)

    def visit_JoinedStr(self, node):
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                inner = value.value
                name = _expr_name(inner)
                if _bytes_literal(inner) is not None or (
                        name and _has_token(name, {"byte",
                                                   "bytearray"})):
                    self.add(
                        node, "warning", "str-of-bytes",
                        "interpolating bytes into an f-string "
                        "inserts their repr -- \"b'...'\" with "
                        "backslash escapes -- not the decoded "
                        "text, so the result carries the b'' "
                        "wrapper into logs, filenames and "
                        "messages. Decode first: "
                        f"{{data.decode('utf-8')}}")
                    break
        self.generic_visit(node)


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("encoding-traps: no *.py files "
                              "under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "encoding-traps: %s: no such file or directory"
                % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="encoding-traps",
        description="Scan Python for text encoding mistakes "
                    "that work on your machine and mojibake or "
                    "crash on someone else's: open() without "
                    "encoding=, errors='ignore' deleting data, "
                    "ascii/latin-1 codecs meeting real names, "
                    "Excel CSV BOMs, subprocess text mode, "
                    "lower() where casefold() was meant. Exit "
                    "code: 0 clean (info findings don't count), "
                    "1 findings, 2 usage problems or unreadable "
                    "files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory "
                             "is scanned recursively for *.py, "
                             "and - reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="encoding-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("encoding-traps: %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("encoding-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
