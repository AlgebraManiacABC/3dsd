"""Splitting original binaries into one relocatable object per symbol.

Each object holds a symbol's original bytes, with the references in them that
are known (references.py) written as relocations. The symbols of .bss have an
object each too, of the right size and with no bytes. What a binary imports is
defined in one more object, `.imports.o`.
"""

import bisect
import hashlib
import os
import shutil
from pathlib import Path

from .config import ProjectConfig
from .ctrtype import CTRBinary
from .elf import ELF, TargetReloc
from .layout import RELOCS_DIR
from .references import Binaries, Piece, Reference, References
from .reloc import encode
from .util import PipelineError, Symbol, listing, split_symbols, warn

#: The object that defines what a binary imports.
IMPORTS_OBJECT = '.imports.o'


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


def _write_object(split_dir: Path, sym: Piece, data: bytes, refs: list[Reference]) -> Path:
    """Write a symbol's split object, shortening its file name if refused.

    The symbol inside keeps its full name either way.
    """
    code = bytearray(data)
    relocs = []
    for ref in refs:
        at = ref.loc - sym.addr
        code[at:at + 4] = encode(ref.rtype, code[at:at + 4], ref.addend)
        relocs.append(TargetReloc(at, ref.rtype, ref.symbol))
    elf = ELF.from_symbols(bytes(code), sym.segment, sym.symbols(), relocs, sym.mode,
                           0 if data else sym.size)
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
                 symbols: list[Symbol], progress: bool = True,
                 refs: References | None = None) -> list[tuple[int, Path]]:
    """Split a binary into per-symbol ELF object files.

    With `refs` the pieces are the ones it cuts, with their relocations, .bss
    and the imports; without, plain bytes.
    """
    data = binary.data
    pieces = refs.image.pieces if refs else [Piece(s, False)
                                             for s in split_symbols(symbols, len(data)) if s.size]
    found = refs.found if refs else []
    step = max(1, len(pieces) // 100)
    splat = []
    for i, sym in enumerate(pieces):
        if progress and i % step == 0:
            print(f"  [SPLIT] {100 * i / len(pieces):.1f}%")
        first = bisect.bisect_left(found, sym.addr, key=lambda r: r.loc)
        last = bisect.bisect_left(found, sym.end, first, key=lambda r: r.loc)
        o_file = _write_object(split_dir, sym, data[sym.addr:sym.end], found[first:last])
        splat.append((sym.addr, o_file))

    total = sum(sym.size for sym in pieces)
    if total != len(data):
        raise RuntimeError(f"Split size mismatch! Expected {len(data)}, got {total}")

    if refs:
        splat += [(sym.addr, _write_object(split_dir, sym, b'', [])) for sym in refs.image.bss]
        if refs.imports:
            ELF.from_symbols(b'', '.text', list(refs.imports.values()),
                             []).write(split_dir / IMPORTS_OBJECT)
    if progress:
        print(f"  [SPLIT] 100% ({len(splat)} objects)")
    return splat


#: Changed whenever the split itself does, so an older one is redone.
_SPLIT_FORMAT = b'3'


def _split_key(refs: References) -> str:
    """Content hash of every input the split output depends on.

    Hashing rather than comparing mtimes: a CSV copied in from elsewhere keeps
    its original timestamp and can be older than the stamp while having
    completely different contents.
    """
    return hashlib.sha256(_SPLIT_FORMAT + refs.key().encode()).hexdigest()


def split_stamp(config: ProjectConfig, name: str) -> Path:
    """The file recording what a binary was last split from."""
    return config.split_dir / name / '.split_stamp'


def split_is_current(config: ProjectConfig, name: str, refs: References) -> bool:
    """Whether a binary's split was made from what there is now."""
    stamp = split_stamp(config, name)
    return stamp.exists() and stamp.read_text().strip() == _split_key(refs)


def run_split(config: ProjectConfig, progress: bool = True):
    """Split all binaries in the project."""
    binaries = Binaries(config)
    for name, binary in config.binaries.items():
        split_dir = config.split_dir / name
        refs = References(binaries, name)
        if split_is_current(config, name, refs):
            if progress:
                print(f"  {name}: up to date, {refs.summary()}")
            continue

        # Start from an empty directory. Objects are named after their symbol,
        # so a renamed or deleted CSV entry would otherwise leave its old .o
        # behind indefinitely -- the split only ever writes, never removes.
        if split_dir.exists():
            shutil.rmtree(split_dir)
        split_dir.mkdir(parents=True, exist_ok=True)

        print(f"Splitting {name}...")
        split_binary(binary, split_dir, config.symbols.get(name, []), progress, refs)
        split_stamp(config, name).write_text(_split_key(refs))
        refs.report()
        print(f"  {name}: {refs.summary()}")
    if binaries.missing:
        warn("some imports have no symbol to be named after, and are kept as addresses:",
             listing([f'{module}: {why}' for module, why in sorted(binaries.missing.items())],
                     '    ', 10))
    _check_strays(config)
    print("Split complete.")


def _check_strays(config: ProjectConfig):
    """Warn about a CSV in relocs/ that belongs to no binary, and so does nothing."""
    folder = config.working_dir / RELOCS_DIR
    known = {p.name for p in config.originals}
    strays = sorted(f.name for f in (folder.iterdir() if folder.is_dir() else [])
                    if f.is_file() and not f.name.startswith('.') and f.stem not in known)
    if strays:
        warn(f"{RELOCS_DIR}/ has files that belong to no binary in orig/:",
             listing(strays, '    ', 10))
