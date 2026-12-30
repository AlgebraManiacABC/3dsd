"""Splitting original binaries into one relocatable object per symbol."""

import hashlib
import os
import shutil
from pathlib import Path

from .config import ProjectConfig
from .ctrtype import CTRBinary
from .elf import ELF
from .layout import SYMBOLS_DIR
from .util import PipelineError, Symbol, split_symbols


def _short_path(split_dir: Path, sym: Symbol) -> Path:
    """Where a split object goes when the system refuses its symbol's full name.

    The address tells apart names that start the same.
    """
    return split_dir / f'{sym.name[:40]}~{sym.addr:08x}.o'


def object_path(split_dir: Path, sym: Symbol) -> Path:
    """The split object written for a symbol, under its full name or a short one."""
    path = split_dir / f'{sym.name}.o'
    # Not Path.exists(), which raises on a name too long in older Pythons.
    return path if os.path.exists(path) else _short_path(split_dir, sym)


def _write_object(split_dir: Path, sym: Symbol, data: bytes) -> Path:
    """Write a symbol's split object, shortening its file name if refused.

    The symbol inside keeps its full name either way.
    """
    elf = ELF.from_bytes_single(data, sym)
    path = split_dir / f'{sym.name}.o'
    try:
        elf.write(path)
    except OSError:
        path = _short_path(split_dir, sym)
        try:
            elf.write(path)
        except OSError as e:
            raise PipelineError(f"Cannot write the split object of {sym.name}: "
                                f"{e.strerror or e}\n  {path.absolute()}") from e
    return path


def split_binary(binary: CTRBinary, split_dir: Path,
                 symbols: list[Symbol], progress: bool = True) -> list[tuple[int, Path]]:
    """Split a binary into per-symbol ELF object files."""
    data = binary.data
    pieces = list(split_symbols(symbols, len(data)))
    step = max(1, len(pieces) // 100)
    splat = []
    for i, sym in enumerate(pieces):
        if progress and i % step == 0:
            print(f"  [SPLIT] {100 * i / len(pieces):.1f}%")
        o_file = _write_object(split_dir, sym, data[sym.addr:sym.addr + sym.size])
        splat.append((sym.addr, o_file))

    total = sum(sym.size for sym in pieces)
    if total != len(data):
        raise RuntimeError(f"Split size mismatch! Expected {len(data)}, got {total}")

    if progress:
        print(f"  [SPLIT] 100% ({len(splat)} objects)")
    return splat


#: Changed whenever the split itself does, so an older one is redone.
_SPLIT_FORMAT = b'2'


def _split_key(binary: CTRBinary, csv_file: Path) -> str:
    """Content hash of every input the split output depends on.

    Hashing rather than comparing mtimes: a CSV copied in from elsewhere keeps
    its original timestamp and can be older than the stamp while having
    completely different contents.
    """
    h = hashlib.sha256(_SPLIT_FORMAT)
    h.update(binary.data)
    if csv_file.exists():
        h.update(csv_file.read_bytes())
    return h.hexdigest()


def split_stamp(config: ProjectConfig, name: str) -> Path:
    """The file recording what a binary was last split from."""
    return config.split_dir / name / '.split_stamp'


def split_is_current(config: ProjectConfig, name: str) -> bool:
    """Whether a binary's split was made from the current original and CSV."""
    stamp = split_stamp(config, name)
    key = _split_key(config.binaries[name], config.working_dir / SYMBOLS_DIR / f'{name}.csv')
    return stamp.exists() and stamp.read_text().strip() == key


def run_split(config: ProjectConfig, progress: bool = True):
    """Split all binaries in the project."""
    sym_dir = config.working_dir / SYMBOLS_DIR
    for name, binary in config.binaries.items():
        split_dir = config.split_dir / name
        stamp = split_stamp(config, name)
        if split_is_current(config, name):
            if progress:
                print(f"  {name}: up to date")
            continue

        # Start from an empty directory. Objects are named after their symbol,
        # so a renamed or deleted CSV entry would otherwise leave its old .o
        # behind indefinitely -- the split only ever writes, never removes.
        if split_dir.exists():
            shutil.rmtree(split_dir)
        split_dir.mkdir(parents=True, exist_ok=True)

        print(f"Splitting {name}...")
        symbols = config.symbols.get(name, [])
        split_binary(binary, split_dir, symbols, progress)
        stamp.write_text(_split_key(binary, sym_dir / f'{name}.csv'))
    print("Split complete.")
