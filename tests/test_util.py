"""Unit tests for the shared helpers in binlens_mcp.util."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import support  # noqa: E402,F401  (adds src/ to sys.path)

from binlens_mcp.errors import BinaryFormatError, FileAccessError, InvalidArgument  # noqa: E402
from binlens_mcp.util import (  # noqa: E402
    check_path_argument,
    entropy,
    entropy_from_counts,
    hashes,
    hex_addr,
    open_binary,
    read_binary,
    read_cstring,
    require_int,
    require_range,
    require_str,
    unpack,
)


class RequireIntTests(unittest.TestCase):
    def test_rejects_bool_and_non_int(self) -> None:
        for value in (True, False, 1.0, "1", None):
            with self.subTest(value=value), self.assertRaises(InvalidArgument):
                require_int(value, "count")
        with self.assertRaises(InvalidArgument) as ctx:
            require_int(True, "count")
        self.assertEqual(ctx.exception.details["got"], "bool")

    def test_bounds_are_inclusive(self) -> None:
        self.assertEqual(require_int(0, "n", minimum=0, maximum=0), 0)
        self.assertEqual(require_int(5, "n", minimum=0, maximum=5), 5)
        with self.assertRaises(InvalidArgument) as ctx:
            require_int(-1, "n", minimum=0)
        self.assertEqual(ctx.exception.details["minimum"], 0)
        with self.assertRaises(InvalidArgument) as ctx:
            require_int(6, "n", maximum=5)
        self.assertEqual(ctx.exception.details["maximum"], 5)


class RequireStrTests(unittest.TestCase):
    def test_rejects_empty_and_non_strings(self) -> None:
        for value in ("", "   ", b"x", 3, None):
            with self.subTest(value=value), self.assertRaises(InvalidArgument):
                require_str(value, "name")
        self.assertEqual(require_str("   ", "name", allow_empty=True), "   ")
        self.assertEqual(require_str("abc", "name"), "abc")


class CheckPathArgumentTests(unittest.TestCase):
    def test_accepts_pathlike_and_bytes(self) -> None:
        self.assertEqual(check_path_argument(Path("a/b")), os.fspath(Path("a/b")))
        self.assertEqual(check_path_argument(b"a/b"), "a/b")

    def test_rejects_bad_paths(self) -> None:
        for value in ("", "  "):
            with self.subTest(value=value), self.assertRaises(InvalidArgument):
                check_path_argument(value)
        with self.assertRaises(InvalidArgument) as ctx:
            check_path_argument("a\x00b")
        self.assertEqual(ctx.exception.details["reason"], "nul_byte")
        with self.assertRaises(InvalidArgument):
            check_path_argument(123)


class BinaryHelperTests(unittest.TestCase):
    def test_hex_addr_keeps_sign_outside_prefix(self) -> None:
        self.assertEqual(hex_addr(0), "0x0")
        self.assertEqual(hex_addr(0x1F), "0x1f")
        self.assertEqual(hex_addr(-0x20), "-0x20")

    def test_read_cstring_edge_cases(self) -> None:
        self.assertIsNone(read_cstring(b"abc", -1))
        self.assertIsNone(read_cstring(b"abc", 3))
        self.assertEqual(read_cstring(b"abc\x00def", 0), "abc")
        self.assertEqual(read_cstring(b"abc\x00def", 4), "def")
        # Unterminated data is capped by max_len; max_len=0 returns an empty string.
        self.assertEqual(read_cstring(b"abcdef", 0, max_len=3), "abc")
        self.assertEqual(read_cstring(b"abcdef", 0, max_len=0), "")

    def test_unpack_and_require_range(self) -> None:
        data = b"\x01\x02\x03\x04"
        self.assertEqual(unpack("<", "H", data, 0, "u16"), (0x0201,))
        with self.assertRaises(BinaryFormatError) as ctx:
            unpack("<", "H", data, 3, "u16")
        self.assertEqual(ctx.exception.code, "truncated_binary")
        with self.assertRaises(BinaryFormatError):
            unpack("<", "H", data, -1, "u16")
        require_range(2, 2, 4, "slack")
        for args in ((-1, 1, 4), (0, -1, 4), (3, 2, 4)):
            with self.subTest(args=args), self.assertRaises(BinaryFormatError):
                require_range(*args, "slack")

    def test_open_binary_rejects_directories_and_nul(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "blob.bin")
            with open(path, "wb") as fh:
                fh.write(b"\x00\xff")
            self.assertEqual(read_binary(path), b"\x00\xff")
            with self.assertRaises(FileAccessError) as ctx:
                open_binary(tmp)
            self.assertEqual(ctx.exception.code, "not_a_file")
            with self.assertRaises(FileAccessError) as ctx:
                open_binary(path + "\x00x")
            self.assertEqual(ctx.exception.code, "invalid_path")
            with self.assertRaises(FileAccessError) as ctx:
                read_binary(os.path.join(tmp, "missing.bin"))
            self.assertEqual(ctx.exception.code, "file_not_found")

    def test_entropy_from_counts(self) -> None:
        self.assertEqual(entropy_from_counts([], 0), 0.0)
        self.assertEqual(entropy_from_counts({1: 4}, 4), 0.0)
        self.assertAlmostEqual(entropy_from_counts([2, 2], 4), 1.0)
        self.assertAlmostEqual(entropy_from_counts({1: 1, 2: 1, 3: 2}, 4), 1.5)

    def test_entropy_and_hashes_on_known_byte_strings(self) -> None:
        self.assertEqual(entropy(b""), 0.0)
        self.assertEqual(entropy(b"aaaa"), 0.0)
        self.assertAlmostEqual(entropy(bytes(range(256))), 8.0)
        self.assertEqual(
            hashes(b"abc"),
            {
                "md5": "900150983cd24fb0d6963f7d28e17f72",
                "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
                "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            },
        )
        self.assertEqual(
            hashes(b""),
            {
                "md5": "d41d8cd98f00b204e9800998ecf8427e",
                "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
        )


if __name__ == "__main__":
    unittest.main()
