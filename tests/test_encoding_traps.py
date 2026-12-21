import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from encoding_traps import main, scan_file, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()




class OpenNoEncoding(unittest.TestCase):
    def test_plain_open(self):
        self.assertIn('open-no-encoding', codes("open('notes.txt')"))

    def test_open_write(self):
        self.assertIn('open-no-encoding', codes("open('out.txt', 'w')"))

    def test_open_append_kw_mode(self):
        self.assertIn('open-no-encoding', codes("open('log.txt', mode='a')"))

    def test_io_open(self):
        self.assertIn('open-no-encoding', codes("io.open('notes.txt')"))

    def test_gzip_text(self):
        self.assertIn('open-no-encoding', codes("gzip.open('data.txt.gz', 'rt')"))

    def test_path_open(self):
        self.assertIn('open-no-encoding', codes('path.open()'))

    def test_binary_ok(self):
        self.assertNotIn('open-no-encoding', codes("open('data.bin', 'rb')"))

    def test_binary_write_ok(self):
        self.assertNotIn('open-no-encoding', codes("open('data.bin', 'wb')"))

    def test_encoding_ok(self):
        self.assertNotIn('open-no-encoding', codes("open('notes.txt', encoding='utf-8')"))

    def test_utf8_alias_ok(self):
        self.assertNotIn('open-no-encoding', codes("open('notes.txt', encoding='utf8')"))

    def test_mode_variable_ok(self):
        self.assertNotIn('open-no-encoding', codes("open('notes.txt', mode)"))

    def test_kwargs_ok(self):
        self.assertNotIn('open-no-encoding', codes("open('notes.txt', **opts)"))

    def test_generic_open_ok(self):
        self.assertNotIn('open-no-encoding', codes('client.open()'))

    def test_path_open_encoding_ok(self):
        self.assertNotIn('open-no-encoding', codes("path.open(encoding='utf-8')"))


class PathText(unittest.TestCase):
    def test_read_text(self):
        self.assertIn('path-text-no-encoding', codes("Path('a.txt').read_text()"))

    def test_write_text(self):
        self.assertIn('path-text-no-encoding', codes('p.write_text(text)'))

    def test_read_encoding_ok(self):
        self.assertNotIn('path-text-no-encoding', codes("p.read_text(encoding='utf-8')"))

    def test_read_positional_ok(self):
        self.assertNotIn('path-text-no-encoding', codes("p.read_text('utf-8')"))

    def test_write_positional_ok(self):
        self.assertNotIn('path-text-no-encoding', codes("p.write_text(text, 'utf-8')"))


class Errors(unittest.TestCase):
    def test_decode_ignore(self):
        self.assertIn('errors-ignore', codes("raw.decode('utf-8', errors='ignore')"))

    def test_encode_ignore(self):
        self.assertIn('errors-ignore', codes("name.encode('ascii', errors='ignore')"))

    def test_open_ignore(self):
        self.assertIn('errors-ignore', codes("open('a.txt', encoding='utf-8', errors='ignore')"))

    def test_positional_ignore(self):
        self.assertIn('errors-ignore', codes("raw.decode('utf-8', 'ignore')"))

    def test_decode_replace(self):
        self.assertIn('errors-replace', codes("raw.decode('utf-8', errors='replace')"))

    def test_encode_replace(self):
        self.assertIn('errors-replace', codes("name.encode('cp1252', errors='replace')"))

    def test_strict_ok(self):
        self.assertNotIn('errors-ignore', codes("raw.decode('utf-8', errors='strict')"))

    def test_surrogateescape_ok(self):
        self.assertNotIn('errors-replace', codes("raw.decode('utf-8', errors='surrogateescape')"))

    def test_default_ok(self):
        self.assertNotIn('errors-ignore', codes("raw.decode('utf-8')"))


class DecodeNoEncoding(unittest.TestCase):
    def test_raw(self):
        self.assertIn('decode-no-encoding', codes('raw_bytes.decode()'))

    def test_body(self):
        self.assertIn('decode-no-encoding', codes('body.decode()'))

    def test_response_content(self):
        self.assertIn('decode-no-encoding', codes('response.content.decode()'))

    def test_stream_read(self):
        self.assertIn('decode-no-encoding', codes('sock_file.read().decode()'))

    def test_recv(self):
        self.assertIn('decode-no-encoding', codes('sock.recv(4096).decode()'))

    def test_explicit_ok(self):
        self.assertNotIn('decode-no-encoding', codes("raw_bytes.decode('utf-8')"))

    def test_unknown_name_ok(self):
        self.assertNotIn('decode-no-encoding', codes('x.decode()'))


class AsciiCodec(unittest.TestCase):
    def test_decode_ascii(self):
        self.assertIn('decode-ascii', codes("raw.decode('ascii')"))

    def test_decode_us_ascii(self):
        self.assertIn('decode-ascii', codes("raw.decode('us-ascii')"))

    def test_decode_ascii_literal_ok(self):
        self.assertNotIn('decode-ascii', codes("b'hello'.decode('ascii')"))

    def test_decode_ascii_replace_ok(self):
        self.assertNotIn('decode-ascii', codes("raw.decode('ascii', errors='replace')"))

    def test_encode_ascii(self):
        self.assertIn('encode-ascii', codes("name.encode('ascii')"))

    def test_encode_ascii_literal_ok(self):
        self.assertNotIn('encode-ascii', codes("'hello'.encode('ascii')"))

    def test_encode_utf8_ok(self):
        self.assertNotIn('encode-ascii', codes("name.encode('utf-8')"))


class Latin1(unittest.TestCase):
    def test_decode_latin1(self):
        self.assertIn('latin1-codec', codes("raw.decode('latin-1')"))

    def test_decode_cp1252(self):
        self.assertIn('latin1-codec', codes("raw.decode('cp1252')"))

    def test_open_iso8859(self):
        self.assertIn('latin1-codec', codes("open('a.txt', encoding='iso-8859-1')"))

    def test_encode_latin1(self):
        self.assertIn('latin1-codec', codes("name.encode('latin-1')"))

    def test_encode_ascii_literal_ok(self):
        self.assertNotIn('latin1-codec', codes("'hello'.encode('latin-1')"))

    def test_decode_utf8_ok(self):
        self.assertNotIn('latin1-codec', codes("raw.decode('utf-8')"))


class Utf16(unittest.TestCase):
    def test_decode_utf16(self):
        self.assertIn('utf16-codec', codes("raw.decode('utf-16')"))

    def test_encode_utf16(self):
        self.assertIn('utf16-codec', codes("text.encode('utf-16')"))

    def test_utf16le_ok(self):
        self.assertNotIn('utf16-codec', codes("raw.decode('utf-16-le')"))


class CsvBom(unittest.TestCase):
    def test_read_csv_utf8(self):
        self.assertIn('csv-utf8-bom', codes("open('in.csv', encoding='utf-8', newline='')"))

    def test_write_csv_utf8(self):
        self.assertIn('csv-utf8-bom', codes("open('out.csv', 'w', encoding='utf-8', newline='')"))

    def test_read_sig_ok(self):
        self.assertNotIn('csv-utf8-bom', codes("open('in.csv', encoding='utf-8-sig', newline='')"))

    def test_write_sig_ok(self):
        self.assertNotIn('csv-utf8-bom', codes("open('out.csv', 'w', encoding='utf-8-sig', newline='')"))

    def test_txt_utf8_ok(self):
        self.assertNotIn('csv-utf8-bom', codes("open('notes.txt', encoding='utf-8')"))

    def test_binary_csv_ok(self):
        self.assertNotIn('csv-utf8-bom', codes("open('in.csv', 'rb')"))


class CsvNewline(unittest.TestCase):
    def test_literal_csv(self):
        self.assertIn('csv-newline-missing', codes("open('in.csv', encoding='utf-8-sig')"))

    def test_newline_ok(self):
        self.assertNotIn('csv-newline-missing', codes("open('in.csv', encoding='utf-8-sig', newline='')"))

    def test_tracked_writer(self):
        self.assertIn('csv-newline-missing', codes("fh = open(path, 'w', encoding='utf-8')\nw = csv.writer(fh)"))

    def test_tracked_reader_ok(self):
        self.assertNotIn('csv-newline-missing', codes("fh = open(path, encoding='utf-8', newline='')\nr = csv.reader(fh)"))

    def test_binary_ok(self):
        self.assertNotIn('csv-newline-missing', codes("open('in.csv', 'rb')"))

    def test_txt_ok(self):
        self.assertNotIn('csv-newline-missing', codes("open('notes.txt', encoding='utf-8')"))


class Json(unittest.TestCase):
    def test_dumps_default(self):
        self.assertIn('json-ensure-ascii', codes('json.dumps(customers)'))

    def test_dump_default(self):
        self.assertIn('json-ensure-ascii', codes('json.dump(customers, fh)'))

    def test_ensure_true_ok(self):
        self.assertNotIn('json-ensure-ascii', codes('json.dumps(customers, ensure_ascii=True)'))

    def test_ensure_false_dumps_ok(self):
        self.assertNotIn('json-ensure-ascii', codes('json.dumps(customers, ensure_ascii=False)'))

    def test_ensure_false_no_encoding(self):
        self.assertIn('json-ensure-ascii', codes("json.dump(data, open('r.json', 'w'), ensure_ascii=False)"))

    def test_ensure_false_utf8_ok(self):
        self.assertNotIn('json-ensure-ascii', codes("json.dump(data, open('r.json', 'w', encoding='utf-8'), ensure_ascii=False)"))

    def test_pickle_ok(self):
        self.assertNotIn('json-ensure-ascii', codes('pickle.dumps(obj)'))

    def test_bare_dumps_ok(self):
        self.assertNotIn('json-ensure-ascii', codes('dumps(obj)'))


class Subprocess(unittest.TestCase):
    def test_text(self):
        self.assertIn('subprocess-text-no-encoding', codes('subprocess.run(cmd, text=True)'))

    def test_universal_newlines(self):
        self.assertIn('subprocess-text-no-encoding', codes('subprocess.check_output(cmd, universal_newlines=True)'))

    def test_popen_text(self):
        self.assertIn('subprocess-text-no-encoding', codes('Popen(cmd, text=True)'))

    def test_encoding_ok(self):
        self.assertNotIn('subprocess-text-no-encoding', codes("subprocess.run(cmd, text=True, encoding='utf-8')"))

    def test_bytes_ok(self):
        self.assertNotIn('subprocess-text-no-encoding', codes('subprocess.run(cmd)'))

    def test_text_false_ok(self):
        self.assertNotIn('subprocess-text-no-encoding', codes('subprocess.run(cmd, text=False)'))


class Locale(unittest.TestCase):
    def test_getpreferredencoding(self):
        self.assertIn('locale-encoding-reliance', codes('enc = locale.getpreferredencoding()'))

    def test_getdefaultlocale(self):
        self.assertIn('locale-encoding-reliance', codes('locale.getdefaultlocale()'))

    def test_setlocale_ok(self):
        self.assertNotIn('locale-encoding-reliance', codes("locale.setlocale(locale.LC_ALL, '')"))


class PrintNonAscii(unittest.TestCase):
    def test_checkmark(self):
        self.assertIn('print-non-ascii', codes("print('done \\u2713')"))

    def test_fstring(self):
        self.assertIn('print-non-ascii', codes("print(f'caf\\u00e9 {name}')"))

    def test_ascii_ok(self):
        self.assertNotIn('print-non-ascii', codes("print('done')"))

    def test_reconfigure_ok(self):
        self.assertNotIn('print-non-ascii', codes("sys.stdout.reconfigure(encoding='utf-8')\nprint('done \\u2713')"))

    def test_variable_ok(self):
        self.assertNotIn('print-non-ascii', codes('print(name)'))


class EncodeDecodeChain(unittest.TestCase):
    def test_encode_decode(self):
        self.assertIn('encode-decode-chain', codes("name.encode('utf-8').decode('latin-1')"))

    def test_same_codec(self):
        self.assertIn('encode-decode-chain', codes("raw.decode('utf-8').encode('utf-8')"))

    def test_transcode_ok(self):
        self.assertNotIn('encode-decode-chain', codes("raw.decode('utf-8').encode('cp1252')"))

    def test_plain_encode_ok(self):
        self.assertNotIn('encode-decode-chain', codes("name.encode('utf-8')"))


class StrOfBytes(unittest.TestCase):
    def test_literal(self):
        self.assertIn('str-of-bytes', codes("str(b'hello')"))

    def test_raw_bytes(self):
        self.assertIn('str-of-bytes', codes('str(raw_bytes)'))

    def test_name_ok(self):
        self.assertNotIn('str-of-bytes', codes('str(name)'))

    def test_fstring_bytes(self):
        self.assertIn('str-of-bytes', codes("f'value: {raw_bytes}'"))

    def test_fstring_name_ok(self):
        self.assertNotIn('str-of-bytes', codes("f'value: {name}'"))


class EncodeSlice(unittest.TestCase):
    def test_direct(self):
        self.assertIn('encode-slice-truncation', codes("name.encode('utf-8')[:10]"))

    def test_via_variable(self):
        self.assertIn('encode-slice-truncation', codes("encoded = name.encode('utf-8')\nshort = encoded[:10]"))

    def test_text_slice_ok(self):
        self.assertNotIn('encode-slice-truncation', codes('name[:10]'))

    def test_index_ok(self):
        self.assertNotIn('encode-slice-truncation', codes("name.encode('utf-8')[0]"))


class BytesSliceDecode(unittest.TestCase):
    def test_slice_decode(self):
        self.assertIn('bytes-slice-decode', codes("raw_bytes[:100].decode('utf-8')"))

    def test_full_decode_ok(self):
        self.assertNotIn('bytes-slice-decode', codes("raw_bytes.decode('utf-8')"))


class LenCodepoints(unittest.TestCase):
    def test_byte_count(self):
        self.assertIn('len-counts-codepoints', codes('byte_count = len(name)'))

    def test_compare_max_bytes(self):
        self.assertIn('len-counts-codepoints', codes('if len(name) > MAX_BYTES:\n    pass'))

    def test_encoded_len_ok(self):
        self.assertNotIn('len-counts-codepoints', codes("byte_count = len(name.encode('utf-8'))"))

    def test_plain_count_ok(self):
        self.assertNotIn('len-counts-codepoints', codes('count = len(name)'))

    def test_compare_number_ok(self):
        self.assertNotIn('len-counts-codepoints', codes('if len(name) > 100:\n    pass'))


class Normalization(unittest.TestCase):
    def test_filename(self):
        self.assertIn('missing-normalization', codes("if filename == 'r\\u00e9sum\\u00e9.pdf':\n    pass"))

    def test_ascii_literal_ok(self):
        self.assertNotIn('missing-normalization', codes("if filename == 'report.pdf':\n    pass"))

    def test_normalize_present_ok(self):
        self.assertNotIn('missing-normalization', codes("import unicodedata\nx = unicodedata.normalize('NFC', filename)\nif filename == 'r\\u00e9sum\\u00e9.pdf':\n    pass"))

    def test_unknown_name_ok(self):
        self.assertNotIn('missing-normalization', codes("if x == 'caf\\u00e9':\n    pass"))


class Casefold(unittest.TestCase):
    def test_lower_name(self):
        self.assertIn('lower-instead-of-casefold', codes("if name.lower() == 'stra\\u00dfe':\n    pass"))

    def test_lower_both(self):
        self.assertIn('lower-instead-of-casefold', codes('if a.lower() == b.lower():\n    pass'))

    def test_lower_code_ok(self):
        self.assertNotIn('lower-instead-of-casefold', codes("if code.lower() == 'abc':\n    pass"))

    def test_casefold_ok(self):
        self.assertNotIn('lower-instead-of-casefold', codes("if name.casefold() == 'strasse':\n    pass"))


class Sort(unittest.TestCase):
    def test_sorted_names(self):
        self.assertIn('locale-blind-sort', codes('ordered = sorted(names)'))

    def test_names_sort(self):
        self.assertIn('locale-blind-sort', codes('names.sort()'))

    def test_sorted_key_ok(self):
        self.assertNotIn('locale-blind-sort', codes('ordered = sorted(names, key=str.casefold)'))

    def test_sort_key_ok(self):
        self.assertNotIn('locale-blind-sort', codes('names.sort(key=str.casefold)'))

    def test_sorted_numbers_ok(self):
        self.assertNotIn('locale-blind-sort', codes('ordered = sorted(numbers)'))


class CodecsOpen(unittest.TestCase):
    def test_codecs_open(self):
        self.assertIn('codecs-open', codes("codecs.open('a.txt', encoding='utf-8')"))

    def test_plain_open_ok(self):
        self.assertNotIn('codecs-open', codes("open('a.txt', encoding='utf-8')"))


class Base64(unittest.TestCase):
    def test_str_literal(self):
        self.assertIn('base64-str-input', codes("base64.b64encode('hello')"))

    def test_name(self):
        self.assertIn('base64-str-input', codes('base64.b64encode(name)'))

    def test_encoded_ok(self):
        self.assertNotIn('base64-str-input', codes("base64.b64encode(name.encode('utf-8'))"))

    def test_raw_bytes_ok(self):
        self.assertNotIn('base64-str-input', codes('base64.b64encode(raw_bytes)'))

    def test_decode_str_ok(self):
        self.assertNotIn('base64-str-input', codes('base64.b64decode(token)'))


class ChrOrd(unittest.TestCase):
    def test_chr_join(self):
        self.assertIn('chr-ord-bytes', codes("''.join(chr(b) for b in data)"))

    def test_map_chr(self):
        self.assertIn('chr-ord-bytes', codes("''.join(map(chr, data))"))

    def test_bytes_ord(self):
        self.assertIn('chr-ord-bytes', codes('bytes(ord(c) for c in text)'))

    def test_join_names_ok(self):
        self.assertNotIn('chr-ord-bytes', codes("', '.join(names)"))

    def test_chr_literal_ok(self):
        self.assertNotIn('chr-ord-bytes', codes('chr(65)'))


class WholeFileDecode(unittest.TestCase):
    def test_read_bytes(self):
        self.assertIn('whole-file-decode', codes("Path('a.txt').read_bytes().decode('utf-8')"))

    def test_binary_read(self):
        self.assertIn('whole-file-decode', codes("open('a.txt', 'rb').read().decode('utf-8')"))

    def test_text_read_ok(self):
        self.assertNotIn('whole-file-decode', codes("open('a.txt', encoding='utf-8').read()"))


class SyntaxError(unittest.TestCase):
    def test_syntax_error(self):
        self.assertIn('syntax-error', codes('def broken(:\n'))

    def test_valid_ok(self):
        self.assertNotIn('syntax-error', codes('x = 1'))


class Cli(unittest.TestCase):
    def write(self, directory, name, source):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(source)
        return path

    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "clean.py",
                              "open('a.txt', encoding='utf-8')\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("0 error(s), 0 warning(s)", out)

    def test_warning_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "trap.py", "open('a.txt')\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 1)
        self.assertIn("open-no-encoding", out)

    def test_missing_file_exit_two(self):
        rc, _, err = run_cli(["/nonexistent/nope.py"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_no_paths_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(ctx.exception.code, 2)

    def test_stdin(self):
        rc, out, _ = run_cli(["-"], stdin_text="open('a.txt')\n")
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>:1:", out)

    def test_stdin_clean(self):
        rc, _, _ = run_cli(["-"], stdin_text="x = 1\n")
        self.assertEqual(rc, 0)

    def test_json_format(self):
        rc, out, _ = run_cli(["--format", "json", "-"],
                             stdin_text="open('a.txt')\n")
        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["findings"][0]["code"],
                         "open-no-encoding")
        self.assertEqual(payload["summary"]["warning"], 1)

    def test_directory_recursion_skips_vcs_and_venv(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "pkg/mod.py", "open('a.txt')\n")
            self.write(tmp, ".git/hook.py", "open('b.txt')\n")
            self.write(tmp, "venv/lib.py", "open('c.txt')\n")
            self.write(tmp, "__pycache__/cached.py",
                       "open('d.txt')\n")
            self.write(tmp, "notes.txt", "open('e.txt')\n")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(rc, 1)
        self.assertIn("1 file(s)", out)
        self.assertNotIn("hook.py", out)
        self.assertNotIn("lib.py", out)

    def test_empty_directory_exit_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run_cli([tmp])
        self.assertEqual(rc, 2)
        self.assertIn("no *.py files", err)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = self.write(tmp, "a.py", "x = 1\n")
            b = self.write(tmp, "b.py", "open('a.txt')\n")
            rc, out, _ = run_cli([a, b])
        self.assertEqual(rc, 1)
        self.assertIn("2 file(s)", out)

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "a.py", "open('a.txt')\n")
            findings = scan_file(path)
        self.assertEqual([f.code for f in findings],
                         ["open-no-encoding"])
        self.assertEqual(findings[0].file, path)

    def test_finding_shape(self):
        finding = scan_text("open('a.txt')")[0]
        self.assertEqual(finding.line, 1)
        self.assertEqual(finding.severity, "warning")
        self.assertIn("cp1252", finding.message)
        self.assertEqual(finding.as_dict()["code"],
                         "open-no-encoding")

    def test_syntax_error_is_error(self):
        findings = scan_text("def broken(:")
        self.assertEqual(findings[0].code, "syntax-error")
        self.assertEqual(findings[0].severity, "error")


if __name__ == "__main__":
    unittest.main()
