"""Run with: python tests/test_cli.py path/to/twx_backup_dec.exe"""

import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

EXE = str(Path(sys.argv.pop(1)).resolve())
TEMP_ROOT = os.environ.get("OPENCODE_TEST_TMP")


def container(algo, key_id, ciphertext, tag, version=1):
    head = b"RMFH\xcc\x9d\x3d\x60" + struct.pack("<HBQ", version, algo, key_id) + bytes(12)
    tail = b"RMFT\xa7\x26\xb7\x33" + struct.pack("<H", 1) + bytes.fromhex(tag)
    return head.ljust(128, b"\0") + bytes.fromhex(ciphertext) + tail.ljust(128, b"\0")


# NIST AES-GCM vectors, zero key, zero IV and zero plaintext.
AES128 = container(1, 1, "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf")
AES256 = container(2, 2, "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919", 2)
EMPTY = container(1, 1, "", "58e2fccefa7e3061367f1d57a4e7455a")


class CliTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        self.base = Path(self.temp.name)
        self.backup = self.base / "backup"
        self.backup.mkdir()
        self.output = self.base / "output"
        self.keys = self.base / "keys.txt"
        self.keys.write_text("\ufeff01 " + "00" * 16 + " # key\n0x2 " + "00" * 32 + "\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, *args, ok=True):
        result = subprocess.run([EXE, *map(str, args)], capture_output=True, encoding="utf-8", errors="replace")
        self.assertEqual(result.returncode == 0, ok, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_usage_uses_project_name(self):
        self.assertIn("twx_backup_dec scan", self.run_cli(ok=False))

    def test_scan_and_decrypt(self):
        (self.backup / "nested").mkdir()
        (self.backup / "nested" / "128").write_bytes(AES128)
        (self.backup / "256").write_bytes(AES256)
        (self.backup / "empty").write_bytes(EMPTY)
        (self.backup / "plain").write_text("not encrypted", encoding="utf-8")
        report = self.run_cli("scan", self.backup)
        self.assertIn("Encrypted files: 3, keys: 2", report)
        self.assertIn("AES-128-GCM", report)
        self.assertIn("AES-256-GCM", report)
        self.assertEqual(report.splitlines()[1].split()[6:], ["2", str(len(AES128) + len(EMPTY))])
        self.run_cli("decrypt", self.backup, self.keys, self.output)
        self.assertEqual((self.output / "nested" / "128").read_bytes(), bytes(16))
        self.assertEqual((self.output / "256").read_bytes(), bytes(16))
        self.assertEqual((self.output / "empty").read_bytes(), b"")
        self.assertFalse((self.output / "plain").exists())

    def test_unicode_paths(self):
        # Keep non-ASCII path coverage without non-English source text.
        backup = self.base / "backup-\u6d4b\u8bd5"
        output = self.base / "output-\u6d4b\u8bd5"
        keys = self.base / "keys-\u6d4b\u8bd5.txt"
        filename = "file-\u6587\u4ef6"
        backup.mkdir()
        (backup / filename).write_bytes(AES128)
        keys.write_text(self.keys.read_text(encoding="utf-8"), encoding="utf-8")
        self.run_cli("decrypt", backup, keys, output)
        self.assertEqual((output / filename).read_bytes(), bytes(16))

    def test_bad_tag_leaves_no_output(self):
        damaged = bytearray(AES128)
        damaged[-118] ^= 1
        (self.backup / "bad").write_bytes(damaged)
        self.assertIn("GCM tag verification failed", self.run_cli("decrypt", self.backup, self.keys, self.output, ok=False))
        self.assertEqual(list(self.output.iterdir()), [])

    def test_existing_output_and_overlapping_directories(self):
        (self.backup / "file").write_bytes(AES128)
        self.output.mkdir()
        dest = self.output / "file"
        dest.write_bytes(b"existing")
        self.assertIn("refusing to overwrite", self.run_cli("decrypt", self.backup, self.keys, self.output, ok=False))
        self.assertEqual(dest.read_bytes(), b"existing")
        for output in (self.backup, self.backup / "nested", self.base):
            self.assertIn("must not overlap", self.run_cli("decrypt", self.backup, self.keys, output, ok=False))
        self.assertEqual((self.backup / "file").read_bytes(), AES128)

    def test_errors_exit_immediately(self):
        (self.backup / "bad").write_bytes(b"RMFH\xcc\x9d\x3d\x60")
        self.assertIn("shorter than 256 bytes", self.run_cli("scan", self.backup, ok=False))
        (self.backup / "bad").unlink()
        (self.backup / "present").write_bytes(AES128)
        (self.backup / "absent").write_bytes(AES256)
        self.keys.write_text("1 " + "00" * 16, encoding="utf-8")
        report = self.run_cli("decrypt", self.backup, self.keys, self.output)
        self.assertIn("Missing key 2 (0x2)", report)
        self.assertIn("skipped missing keys: 1", report)
        self.assertEqual((self.output / "present").read_bytes(), bytes(16))
        self.assertFalse((self.output / "absent").exists())

    def test_invalid_keys_and_key_length(self):
        (self.backup / "file").write_bytes(AES128)
        self.keys.write_text("1 " + "00" * 32, encoding="utf-8")
        self.assertIn("Key length does not match", self.run_cli("decrypt", self.backup, self.keys, self.output, ok=False))
        self.assertEqual(list(self.output.iterdir()), [])
        self.keys.write_text("1 " + "zz" * 16, encoding="utf-8")
        self.assertIn("non-hexadecimal", self.run_cli("decrypt", self.backup, self.keys, self.output, ok=False))

    def test_invalid_container_fields(self):
        file = self.backup / "file"
        cases = [
            (8, 3, "Unsupported header version"),
            (10, 3, "Unsupported algorithm ID"),
            (-128, 0, "Invalid RMFT tail magic"),
            (-120, 2, "Unsupported tail version"),
        ]
        for offset, value, message in cases:
            with self.subTest(message=message):
                damaged = bytearray(AES128)
                damaged[offset] = value
                file.write_bytes(damaged)
                self.assertIn(message, self.run_cli("scan", self.backup, ok=False))

    def test_duplicate_and_invalid_key_ids(self):
        (self.backup / "file").write_bytes(AES128)
        key = "00" * 16
        for text, message in [(f"1 {key}\n0x1 {key}", "duplicate key ID"),
                              (f"-1 {key}", "cannot have a sign"),
                              (f"18446744073709551616 {key}", "invalid key ID")]:
            with self.subTest(text=text):
                self.keys.write_text(text, encoding="utf-8")
                self.assertIn(message, self.run_cli("decrypt", self.backup, self.keys, self.output, ok=False))

    def test_decrypt_multiple_chunks(self):
        # Zero key and IV; the tag is computed from the GCM GHASH of this ciphertext.
        ciphertext = "0388dace60b6a392f328c2b971b2fe78" * 65537 + "00"
        large_file = container(1, 1, ciphertext, "474579307de82d3577e9788763f1a48b")
        (self.backup / "large").write_bytes(large_file)
        self.run_cli("decrypt", self.backup, self.keys, self.output)
        plaintext = (self.output / "large").read_bytes()
        self.assertEqual(len(plaintext), 1048593)
        self.assertEqual(plaintext[:16], bytes(16))


if __name__ == "__main__":
    unittest.main()
