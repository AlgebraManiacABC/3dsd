"""Splitting original binaries into one relocatable object per symbol."""

import hashlib
import shutil
from pathlib import Path

from .config import ProjectConfig
from .ctrtype import CTRBinary
from .elf import ELF
from .layout import SYMBOLS_DIR
from .util import Symbol, sanitize


def split_binary(binary: CTRBinary, split_dir: Path,
                 symbols: list[Symbol], progress: bool = True) -> list[tuple[int, Path]]:
    """Split a binary into per-symbol ELF object files."""
    bin_data = binary.data
    bin_size = len(bin_data)
    symbol_dict = {sym.addr: sym for sym in symbols}
    addrs = sorted([sym.addr for sym in symbols if sym.addr >= 0])
    progress_addrs = {addrs[i] for i in range(0, len(addrs), max(1, len(addrs) // 100))}
    splat = []
    total_bin_data = 0
    total_named = 0
    total_inter = 0
    cur_addr = 0
    idx = 0
    last_segment = '.text'

    while idx < len(addrs) or cur_addr < bin_size:
        if progress and cur_addr in progress_addrs:
            print(f"  [SPLIT] {100 * cur_addr / bin_size:.1f}%")

        if idx >= len(addrs):
            sym_name = f'{cur_addr:08x}'
            symbol_bytes = bin_data[cur_addr:]
            sym = Symbol(cur_addr, sym_name, '$d', bin_size - cur_addr, last_segment)
            total_inter += sym.size
            cur_addr += sym.size
        elif cur_addr == addrs[idx]:
            sym = symbol_dict[cur_addr]
            sym_name = sanitize(sym.name)
            next_addr = addrs[idx + 1] if idx + 1 < len(addrs) else bin_size
            sym_size = min(sym.size, next_addr - cur_addr)
            symbol_bytes = bin_data[sym.addr:sym.addr + sym_size]
            sym = Symbol(cur_addr, sym_name, sym.mode, sym_size, sym.segment)
            last_segment = sym.segment
            cur_addr += sym.size
            total_named += sym.size
            idx += 1
        elif cur_addr < addrs[idx]:
            sym_name = f'{cur_addr:08x}'
            symbol_bytes = bin_data[cur_addr:addrs[idx]]
            sym = Symbol(cur_addr, sym_name, "$d", addrs[idx] - cur_addr, last_segment)
            cur_addr = addrs[idx]
            total_inter += sym.size
        else:
            raise RuntimeError(
                f"cur_addr ({cur_addr:08x}) grew beyond next symbol ({addrs[idx]:08x})!")

        o = ELF.from_bytes_single(symbol_bytes, sym)
        total_bin_data += len(o.data)
        o_file = split_dir / f'{sanitize(sym.name)}.o'
        o.write(o_file)
        splat.append((sym.addr, o_file))

    total_symbol_size = total_named + total_inter
    if total_bin_data != bin_size or bin_size != total_symbol_size:
        raise RuntimeError(
            f"Split size mismatch! Expected {bin_size}, got {total_bin_data} "
            f"and {total_symbol_size}")

    if progress:
        print(f"  [SPLIT] 100% ({len(splat)} objects)")
    return splat


def _split_key(binary: CTRBinary, csv_file: Path) -> str:
    """Content hash of every input the split output depends on.

    Hashing rather than comparing mtimes: a CSV copied in from elsewhere keeps
    its original timestamp and can be older than the stamp while having
    completely different contents.
    """
    h = hashlib.sha256()
    h.update(binary.data)
    if csv_file.exists():
        h.update(csv_file.read_bytes())
    return h.hexdigest()


def run_split(config: ProjectConfig, progress: bool = True):
    """Split all binaries in the project."""
    sym_dir = config.working_dir / SYMBOLS_DIR
    for name, binary in config.binaries.items():
        split_dir = config.split_dir / name
        stamp = split_dir / '.split_stamp'
        key = _split_key(binary, sym_dir / f'{name}.csv')

        if stamp.exists() and stamp.read_text().strip() == key:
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
        stamp.write_text(key)
    print("Split complete.")
