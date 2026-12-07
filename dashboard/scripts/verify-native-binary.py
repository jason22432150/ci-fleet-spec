"""Check a linked native desktop executable's actual machine header.

No execution, signing or packaging. A matching header is not a runtime test.
"""
import pathlib
import struct
import sys

def require(ok, message):
    if not ok:
        raise SystemExit(message)

def inspect(path, target):
    require(path.is_file() and path.stat().st_size >= 256, "Missing or truncated executable")
    with path.open("rb") as stream:
        head = stream.read(64)
        if target == "x86_64-pc-windows-msvc":
            require(head[:2] == b"MZ", "Missing DOS executable header")
            offset = struct.unpack_from("<I", head, 60)[0]
            require(64 <= offset <= min(path.stat().st_size - 26, 1 << 20),
                    "Invalid PE header offset")
            stream.seek(offset)
            pe = stream.read(26)
            require(pe[:4] == b"PE\0\0" and struct.unpack_from("<H", pe, 4)[0] == 0x8664,
                    "Expected native AMD64 PE")
            require(struct.unpack_from("<H", pe, 24)[0] == 0x20B, "Expected PE32+")
            flags = struct.unpack_from("<H", pe, 22)[0]
            require(flags & 0x0002 and not flags & 0x2000, "Not a standalone executable")
        elif target == "x86_64-unknown-linux-gnu":
            require(head[:7] == b"\x7fELF\x02\x01\x01", "Expected ELF64 little-endian v1")
            kind, machine, version = struct.unpack_from("<HHI", head, 16)
            entry = struct.unpack_from("<Q", head, 24)[0]
            require(kind in (2, 3) and machine == 62 and version == 1 and entry != 0,
                    "Expected linked AMD64 ELF executable")
        elif target in ("aarch64-apple-darwin", "x86_64-apple-darwin"):
            require(head[:4] == b"\xcf\xfa\xed\xfe", "Expected thin little-endian Mach-O 64")
            cpu, _, kind = struct.unpack_from("<III", head, 4)
            expected = 0x0100000C if target.startswith("aarch64") else 0x01000007
            require(cpu == expected and kind == 2, "Unexpected Mach-O CPU or file type")
        else:
            raise SystemExit("Unsupported target")
    print(f"PASS: linked native executable header matches {target}")

if __name__ == "__main__":
    require(len(sys.argv) == 3, "Usage: verify-native-binary.py TARGET PATH")
    inspect(pathlib.Path(sys.argv[2]), sys.argv[1])
