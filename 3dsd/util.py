"""Shared primitives: binary I/O, symbols, relocations and small helpers."""

import os
import re
import struct
import sys
from collections.abc import Iterator
from enum import IntEnum
from io import BytesIO
from pathlib import Path
from typing import Protocol

#: ANSI colours: red for errors, orange for warnings.
RED = '\x1b[31m'
ORANGE = '\x1b[38;5;208m'
RESET = '\x1b[0m'


def use_color() -> bool:
    """Colour unless NO_COLOR; forced under `3dsd build`, which reads ninja's
    output through a pipe and sets CLICOLOR_FORCE so the escapes survive."""
    if os.environ.get('NO_COLOR'):
        return False
    return bool(os.environ.get('CLICOLOR_FORCE')) or sys.stdout.isatty()


def listing(items: list[str], indent: str, limit: int = 5) -> list[str]:
    """The first `limit` of `items`, indented, and a count of the rest."""
    lines = [f"{indent}{item}" for item in items[:limit]]
    if len(items) > limit:
        lines.append(f"{indent}... and {len(items) - limit:,} more")
    return lines


def warn(message: str, details: list[str] | tuple[str, ...] = ()):
    """Print an indented `Warning:` line and its detail lines.

    The whole block is orange where colour is on. `details` are printed as
    given, so they carry their own indentation.
    """
    lines = [f'  Warning: {message}', *details]
    if use_color():
        lines = [f'{ORANGE}{line}{RESET}' for line in lines]
    print('\n'.join(lines))


class PipelineError(Exception):
    """A problem with the project or its inputs, reported without a traceback.

    Raised for anything the user fixes by editing their project -- a missing
    directory, a bad config.yaml entry, a compiler that reports the wrong version
    -- as opposed to a bug in the pipeline itself.
    """


class BinaryReader:
    """Little-endian reader over an in-memory byte string."""

    def __init__(self, name: str, data: bytes):
        self._stream = BytesIO(data)
        self.name = name

    @classmethod
    def from_path(cls, path: Path) -> "BinaryReader":
        return cls(path.name, path.read_bytes())

    def seek(self, offset: int):
        self._stream.seek(offset)

    def tell(self) -> int:
        return self._stream.tell()

    def read_bytes(self, size: int) -> bytes:
        return self._stream.read(size)

    def read_u8(self) -> int:
        return struct.unpack("<B", self._stream.read(1))[0]

    def read_u16(self) -> int:
        return struct.unpack("<H", self._stream.read(2))[0]

    def read_u32(self) -> int:
        return struct.unpack("<I", self._stream.read(4))[0]

    def read_s32(self) -> int:
        return struct.unpack("<i", self._stream.read(4))[0]

    def read_str(self) -> str:
        buf = BytesIO()
        while True:
            b = self._stream.read(1)
            if not b or b == b'\x00':
                break
            buf.write(b)
        return buf.getvalue().decode('utf-8')


class BinaryWriter:
    """Little-endian writer into an in-memory buffer; seeking past the end
    zero-fills."""

    def __init__(self):
        self._stream = BytesIO()

    def seek(self, offset: int):
        self._stream.seek(offset)

    def tell(self) -> int:
        return self._stream.tell()

    def write_bytes(self, data: bytes):
        self._stream.write(data)

    def write_u8(self, value: int):
        self._stream.write(struct.pack("<B", value))

    def write_u16(self, value: int):
        self._stream.write(struct.pack("<H", value))

    def write_u32(self, value: int):
        self._stream.write(struct.pack("<I", value))

    def write_s32(self, value: int):
        self._stream.write(struct.pack("<i", value))

    def write_str(self, s: str):
        self._stream.write(s.encode('utf-8') + b'\x00')

    def flush(self, path: Path):
        path.write_bytes(self._stream.getvalue())

    def getvalue(self) -> bytes:
        return self._stream.getvalue()


class Writable(Protocol):
    """Anything that can serialise itself into a BinaryWriter."""

    def write(self, writer: BinaryWriter) -> None:
        """Serialise into `writer` at its current position."""


class WritableStr(str):
    """A str that writes itself NUL-terminated."""

    def write(self, writer: BinaryWriter) -> None:
        """Write the string and its terminator."""
        writer.write_str(self)


class WritableBytes(bytes):
    """A bytes object that writes itself verbatim."""

    def write(self, writer: BinaryWriter) -> None:
        """Write the bytes as they are."""
        writer.write_bytes(self)


class Symbol:
    """One row of a symbol CSV. `addr` is made relative to the binary's base
    address once the binary is known."""

    def __init__(self, addr: int, name: str, mode: str, size: int, segment: str,
                 namespace: str = ''):
        self.addr = addr
        self.name = name
        self.mode = mode
        self.size = size
        self.segment = segment
        self.namespace = namespace

    @property
    def is_stdlib(self) -> bool:
        """True for anything in the C++ `std` namespace.

        These come out of the toolchain's `.a` files rather than the game's
        own source, so they are excluded from the objdiff target: nobody is
        going to decompile them, and counting them only deflates the
        completion percentage. The bytes still exist in the split, so the
        relinked binary stays byte-perfect either way.
        """
        return self.namespace == 'std' or self.namespace.startswith('std::')


class RelocationType(IntEnum):
    """ARM ELF relocation types; unlisted values become R_ARM_UNKNOWN_<n>."""
    R_ARM_NONE = 0
    R_ARM_PC24 = 1
    R_ARM_ABS32 = 2
    R_ARM_REL32 = 3
    R_ARM_THM_PC22 = 10
    R_ARM_CALL = 28
    R_ARM_JUMP24 = 29
    R_ARM_TARGET1 = 38
    R_ARM_V4BX = 40
    R_ARM_PREL31 = 42
    R_ARM_THM_JUMP11 = 102
    R_ARM_THM_JUMP8 = 103

    @classmethod
    def _missing_(cls, value):
        obj = int.__new__(cls, value)
        obj._name_ = f'R_ARM_UNKNOWN_{value}'
        obj._value_ = value
        return obj


def get_name(data: bytes, off: int) -> str:
    """The NUL-terminated string starting at `off` in a string table."""
    end = data.index(b'\x00', off)
    return data[off:end].decode('utf-8')


def pad_to_4(writer: BinaryWriter):
    """Zero-pad the writer up to the next 4-byte boundary."""
    while writer.tell() % 4 != 0:
        writer.write_u8(0)


def sanitize(name: str) -> str:
    """Make a symbol name safe to use as a file name on every platform."""
    return re.sub(r'[<>:"/\\|?*`()\']', '_', name)


#: What armlink calls a veneer: `$Ven$<type>$<I|L|S>$$<symbol>`.
_VENEER_NAME = re.compile(r'\$Ven\$\w+\$\w+\$\$(?=.)')
#: What it calls an import (PLT) stub: `<symbol>@<soname>`.
_IMPORT_NAME = re.compile(r'(?<=[^@])@[^@]+$')


def is_import_stub(name: str) -> bool:
    """Whether a name is that of a stub calling into another module."""
    return _IMPORT_NAME.search(name) is not None


def called_name(name: str) -> str:
    """The symbol a linker-generated stub stands for; any other name as it is.

    armlink makes import stubs and veneers, so a compiled object never refers
    to one: it names the symbol itself, and only that name can pair with it.
    """
    return _IMPORT_NAME.sub('', _VENEER_NAME.sub('', name, count=1))


def posix(p: Path | str) -> str:
    """A path with forward slashes, as build.ninja and objdiff.json want."""
    return str(p).replace('\\', '/')


def split_symbols(symbols: list[Symbol], bin_size: int) -> Iterator[Symbol]:
    """Every object the split cuts a binary into, in address order.

    Named symbols come under their sanitized name, each cut short where the
    next begins, and each unnamed stretch between them under its address. A
    size is the number of bytes held, so the sizes add up to the binary's; a
    symbol past the end of the file (.bss) holds none.

    A gap takes the segment of the symbol before it, except `.bss`: a label at
    the very end of .data may be a .bss one while the page padding after it is
    still in the file, and a .bss section would hold none of those bytes.
    """
    by_addr = {sym.addr: sym for sym in symbols if sym.addr >= 0}
    addrs = sorted(by_addr)
    segment = '.text'
    cur = 0
    for i, addr in enumerate(addrs):
        if cur < min(addr, bin_size):
            yield Symbol(cur, f'{cur:08x}', '$d', min(addr, bin_size) - cur, segment)
        sym = by_addr[addr]
        end = min(addr + sym.size, bin_size, *addrs[i + 1:i + 2])
        size = max(end - addr, 0)
        if sym.segment != '.bss':
            segment = sym.segment
        yield Symbol(addr, sanitize(sym.name), sym.mode, size,
                     segment if size else sym.segment)
        cur = addr + size
    if cur < bin_size:
        yield Symbol(cur, f'{cur:08x}', '$d', bin_size - cur, segment)
