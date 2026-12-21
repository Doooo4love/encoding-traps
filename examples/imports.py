"""A customer import/export script that works on one machine.

Every line here runs on the developer's laptop, where the locale
is UTF-8 and the test customers are called Smith and Jones. The
first real export -- José in Zürich, Łukasz in Kraków -- is
where it falls apart: mojibake in Excel, a KeyError on the first
CSV header, names silently losing characters. This is the file
encoding-traps is pointed at in the README; it is deliberately
trap-laden, not code to copy.
"""

import base64
import codecs
import csv
import json
import locale
import subprocess
from pathlib import Path


def load_customers(raw_bytes, response):
    # No encoding anywhere: the locale decides.
    with open("customers.csv") as fh:
        rows = list(csv.DictReader(fh))
    notes = Path("notes.txt").read_text()
    legacy = codecs.open("legacy.txt", encoding="latin-1").read()
    # Guesses, each one a crash or a mojibake waiting for data.
    payload = raw_bytes.decode()
    body = response.content.decode("ascii", errors="ignore")
    feed = raw_bytes.decode("latin-1")
    return rows, notes, legacy, payload, body, feed


def export_customers(customers, name):
    # Excel will guess cp1252 for this file and mangle the names.
    with open("export.csv", "w", encoding="utf-8") as export_fh:
        writer = csv.writer(export_fh)
        writer.writerows(customers)
    with open("report.json", "w") as report_fh:
        json.dump(customers, report_fh, ensure_ascii=False)
    print("exported ✓")
    # Crashes on the first customer whose name is not ASCII.
    slug = name.encode("ascii")
    token = base64.b64encode(name)
    return slug, token


def tidy(name, filename, raw_bytes, customers):
    if name.lower() == "straße":
        print("match")
    if filename == "résumé.pdf":
        print("found it")
    names = sorted(customers)
    short = name.encode("utf-8")[:10]
    head = raw_bytes[:100].decode("utf-8")
    byte_count = len(name)
    label = str(raw_bytes)
    again = name.encode("utf-8").decode("latin-1")
    return names, short, head, byte_count, label, again


def run_tool():
    out = subprocess.run(["tool", "--list"], text=True,
                         capture_output=True)
    encoding = locale.getpreferredencoding()
    blob = Path("archive.bin").read_bytes().decode("utf-16")
    return out.stdout, encoding, blob
