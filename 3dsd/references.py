"""What the words and branches of each binary refer to, from facts alone.

The split writes every known reference as a relocation against a symbol, so
that its objects can be linked at other addresses. Two sources say where the
references are, and nothing here is ever guessed from a value:

* **The CRO tables.** A module's own list every pointer in it and everything
  it imports. `static.crs` lists the same for code.bin, which has no table of
  its own: there, only the pointers into modules.
* **`relocs/<binary>.csv`**, optional, for everything else: code.bin's own
  pointers, and branches, which the linker resolved and no table mentions.
  Every row is checked against the original bytes.

A reference is an address, and is written against the piece of the split that
holds it (`Image`), by the one name the split keeps there, plus an offset.
Where that name cannot express it, the piece defines a second label:

* `Func|d0`: the start of a Thumb function as plain data. The linker sets
  bit 0 of every address it takes from a Thumb function's symbol.
* `Func|a24`, `Func|t24`: ARM or Thumb code at an offset, for a branch whose
  mode or alignment the piece's own symbol does not have.

An import is written against `<module>:<name>`, by the name the other binary's
split has there. `sanitize` leaves neither `|` nor `:` in a split symbol's
name, so an import can never bind to a symbol in the module itself, not even
to the stub that armlink names `f@|static|`.
"""

import bisect
import contextlib
import csv
import hashlib
import io
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from .config import ProjectConfig, load_symbol_file
from .ctrtype import CRO, STATIC_MODULE, CTRBinary, CTRSectionType, Import, SegmentOffset
from .elf import SHN_ABS, STT_FUNC, STT_OBJECT, ObjectSymbol
from .layout import RELOCS_DIR, SYMBOLS_DIR
from .reloc import PC_BIAS, implicit_addend
from .util import (
    BinaryReader,
    PipelineError,
    RelocationType,
    Symbol,
    listing,
    sanitize,
    split_symbols,
    warn,
)

#: Where a symbol CSV has a module's .bss, which is nowhere in the file:
#: Ghidra's CTRLoader maps it here.
MODULE_BSS = 0x80000000

#: Where imports are linked in situ. Those from code.bin are at their real
#: address. A module has none until it is loaded, so each gets a range of its
#: own, and a reference to the wrong one never has the right value.
_MODULE_RANGE = 0x10000000
_MODULE_STRIDE = 0x01000000
_UNKNOWN_SEGMENT_STRIDE = 0x00300000

_ABS32 = RelocationType.R_ARM_ABS32
#: The types a CRO table may give a pointer. Both mean the same.
_TABLE_POINTERS = (_ABS32, RelocationType.R_ARM_TARGET1)

#: The types `relocs/<binary>.csv` may use.
ROW_TYPES = {
    'ABS32': _ABS32,
    'REL32': RelocationType.R_ARM_REL32,
    'CALL': RelocationType.R_ARM_CALL,
    'JUMP24': RelocationType.R_ARM_JUMP24,
    'THM_CALL': RelocationType.R_ARM_THM_PC22,
    'NONE': RelocationType.R_ARM_NONE,
}
_ROW_COLUMNS = ('Location', 'Type', 'Target')
_HEX = re.compile(r'(?:0[xX])?([0-9a-fA-F]+)')


# --- A binary in pieces ------------------------------------------------------

@dataclass(frozen=True)
class Label:
    """A further symbol a piece defines, at an offset in it."""
    name: str
    offset: int
    thumb: bool
    code: bool


class Piece(Symbol):
    """One object of the split: a symbol, or the unnamed bytes between two."""

    def __init__(self, sym: Symbol, gap: bool):
        super().__init__(sym.addr, sym.name, sym.mode, sym.size, sym.segment)
        self.gap = gap
        self.labels: dict[str, Label] = {}

    @property
    def end(self) -> int:
        return self.addr + self.size

    @property
    def thumb(self) -> bool:
        return self.mode == '$t'

    def add(self, name: str, offset: int, mode: str, code: bool = True):
        """Define a label at `offset`."""
        self.labels[name] = Label(name, offset, mode == '$t', code and mode != '$d')

    def symbols(self) -> list[ObjectSymbol]:
        """Everything the piece's object defines, its own name first."""
        return [ObjectSymbol(self.name, int(self.thumb), self.size, STT_FUNC),
                *(ObjectSymbol(x.name, x.offset | x.thumb, 0,
                               STT_FUNC if x.code else STT_OBJECT)
                  for x in self.labels.values())]


def _pointer(piece: Piece, offset: int) -> tuple[Label | None, int]:
    """`(label, addend)` for a pointer to `offset` in a piece, Thumb bit included.

    No label means the piece's own symbol.
    """
    if not piece.thumb:
        return None, offset
    if offset & 1:
        return None, offset - 1  # the linker sets the bit
    return Label(f'{piece.name}|d0', 0, False, False), offset


def _branch(piece: Piece, offset: int, thumb: bool, rtype: int) -> tuple[Label | None, int]:
    """`(label, addend)` for a branch to code at `offset` in a piece."""
    bias = PC_BIAS[rtype]
    # An ARM branch, and so its addend, counts in words; a Thumb one in halves.
    step = 2 if rtype == RelocationType.R_ARM_THM_PC22 else 4
    if piece.thumb == thumb and offset % step == 0:
        return None, offset - bias
    return Label(f"{piece.name}|{'t' if thumb else 'a'}{offset:x}", offset, thumb, True), -bias


@dataclass(frozen=True)
class _Pointer:
    """A place the CRO tables say holds a pointer: into this binary (`target`,
    an offset and whether it is in .bss), or to an import."""
    loc: int
    rtype: int
    addend: int = 0
    target: tuple[int, bool] | None = None
    source: Import | None = None


@dataclass
class _Row:
    """One row of a `relocs/` CSV; `error` says what is wrong with it."""
    line: int
    text: str
    location: int = 0
    kind: str = ''
    target: str = ''
    addend: int = 0
    error: str = ''


class Image:  # pylint: disable=too-many-instance-attributes
    """One binary as the split cuts it up.

    Places are offsets into `binary.data`. A module's .data follows its .text
    and .rodata there, though not in the file, and .bss comes after the bytes
    -- except in code.bin, where it begins where .data ends, and the file's last
    page overlaps it. So an offset goes with a flag that says it is in .bss.
    """

    def __init__(self, binary: CTRBinary, symbols: list[Symbol], markers: list[Symbol],
                 tables: CRO | None = None, rows: list[_Row] | None = None):
        self.binary = binary
        self.tables = tables
        self.rows = rows or []
        self.base = binary.base_addr
        self.size = len(binary.data)
        self.module = isinstance(binary.binary, CRO)

        found = [(s, self.place(s.addr, s.segment == '.bss')) for s in symbols]
        self.bss_start, self.bss_end = self._bss_range(
            [(s, p[0]) for s, p in found if p and p[1]])
        self.symbols: list[tuple[Symbol, bool]] = []
        for sym, where in found:
            if where is not None and (not where[1] or
                                      self.bss_start <= where[0] <= self.bss_end):
                self.symbols.append((Symbol(where[0], sym.name, sym.mode, sym.size,
                                            sym.segment), where[1]))
        #: By their names in the CSV, and by those the split gives them.
        self.names = {sanitize(s.name): (s, bss) for s, bss in self.symbols}
        self.names.update({s.name: (s, bss) for s, bss in self.symbols})

        self.pointers = self._read_tables()
        words = sorted({p.loc for p in self.pointers} | {
            place[0] for r in self.rows if not r.error and r.kind != 'NONE'
            and (place := self.place(r.location - self.base)) is not None and not place[1]})
        self.pieces = _join(_cut([s for s, bss in self.symbols if not bss], self.size), words)
        self.bss = self._cut_bss()
        self._starts = [p.addr for p in self.pieces]
        self._bss_starts = [p.addr for p in self.bss]

        self._marks = sorted(((place[0], m) for m in markers
                              if (place := self.place(m.addr)) is not None and not place[1]),
                             key=lambda x: x[0])
        self._mark_starts = [addr for addr, _ in self._marks]

    # --- Addresses ---

    def place(self, addr: int, bss: bool = False) -> tuple[int, bool] | None:
        """Where a CSV's Location, relative to the base address, is; None if nowhere."""
        if not self.module:
            return (addr, bss or addr >= self.size) if addr >= 0 else None
        cro = self.binary.binary
        location = addr + self.base
        if 0 <= addr < self.binary.text_size:
            return addr, False
        if 0 <= location - cro.data.off < self.size - self.binary.text_size:
            return self.binary.text_size + location - cro.data.off, False
        if location >= MODULE_BSS:
            return self.size + location - MODULE_BSS, True
        return None

    def location(self, offset: int, bss: bool = False) -> int:
        """The Location a CSV gives an offset."""
        if self.module and bss:
            return MODULE_BSS + offset - self.size
        if self.module and offset >= self.binary.text_size:
            return self.binary.binary.data.off + offset - self.binary.text_size
        return self.base + offset

    def segment_place(self, where: SegmentOffset) -> tuple[int, bool] | None:
        """Where an offset into one of the segments the tables list is."""
        seg = self.tables.segment(where.index) if self.tables else None
        # A pointer to the end of a segment is one past its last byte.
        if seg is None or where.off > seg.size:
            return None
        if not self.module:
            offset = seg.off + where.off - self.base
            return offset, offset >= self.bss_start
        if seg.type == CTRSectionType.BSS:
            return self.bss_start + where.off, True
        cro = self.binary.binary
        if 0 <= seg.off - cro.text.off < self.binary.text_size:
            return seg.off - cro.text.off + where.off, False
        if 0 <= seg.off - cro.data.off <= len(cro.data.obj):
            return self.binary.text_size + seg.off - cro.data.off + where.off, False
        return None

    def _bss_range(self, symbols: list[tuple[Symbol, int]]) -> tuple[int, int]:
        """Where .bss begins and ends; by its symbols if nothing else says."""
        if self.module:
            return self.size, self.size + sum(
                s.size for s in self.binary.binary.segment_table.obj
                if s.type == CTRSectionType.BSS)
        exheader = self.binary.exheader
        if exheader is not None:
            start = exheader.bss.off - self.base
            return start, start + exheader.bss.size
        start = min((addr for _, addr in symbols), default=self.size)
        return start, max((addr + s.size for s, addr in symbols), default=start)

    # --- Pieces ---

    def _cut_bss(self) -> list[Piece]:
        """.bss in pieces; unnamed ones are told from the file's by a suffix."""
        shifted = [Symbol(s.addr - self.bss_start, s.name, s.mode, s.size, '.bss')
                   for s, bss in self.symbols if bss]
        pieces = _cut(shifted, self.bss_end - self.bss_start)
        for piece in pieces:
            piece.addr += self.bss_start
            piece.segment = '.bss'
            if piece.gap:
                piece.name = f'{piece.addr:08x}.bss'
        return pieces

    def find(self, offset: int, bss: bool = False) -> tuple[Piece, int] | None:
        """The piece at an offset and the offset into it. The end of the last
        piece counts as part of it."""
        pieces, starts = (self.bss, self._bss_starts) if bss else (self.pieces, self._starts)
        i = bisect.bisect_right(starts, offset) - 1
        if i < 0 or offset > pieces[i].end:
            return None
        return pieces[i], offset - pieces[i].addr

    def mode_at(self, offset: int, bss: bool = False) -> str | None:
        """What the CSV says is at an offset: `$a`, `$t` or `$d`; None if nothing."""
        hit = self.find(offset, bss)
        if hit is None:
            return None
        piece, inner = hit
        own = None if piece.gap else '$d' if piece.segment != '.text' else piece.mode
        # Two symbols joined into one piece each keep their mode.
        for label in piece.labels.values():
            if 0 < label.offset <= inner and '|' not in label.name:
                own = '$t' if label.thumb else '$a' if label.code else '$d'
        i = -1 if bss else bisect.bisect_right(self._mark_starts, offset) - 1
        if i >= 0 and self._mark_starts[i] >= piece.addr:
            addr, mark = self._marks[i]
            if mark.mode != '$d' or not mark.size or offset < addr + mark.size:
                return mark.mode
        return own

    def _read_tables(self) -> list[_Pointer]:
        """Every place the tables list, decoded."""
        if self.tables is None:
            return []
        found = []
        for e in self.tables.internal_relocs.obj:
            place = self.segment_place(e.seg_off)
            if place is not None and not place[1]:
                target = self.segment_place(SegmentOffset(e.segment, e.addend))
                found.append(_Pointer(place[0], e.type, target=target))
        for source in self.tables.imports():
            for use in source.uses:
                place = self.segment_place(use.seg_off)
                if place is not None and not place[1]:
                    found.append(_Pointer(place[0], use.type, use.addend, source=source))
        if len(found) != len(self.tables.internal_relocs.obj) + len(
                self.tables.import_relocations.obj):
            raise PipelineError(f"{self.tables.name}: its relocation tables name places outside "
                                f"{self.binary.name}.")
        return found


def _cut(symbols: list[Symbol], size: int) -> list[Piece]:
    """`split_symbols` as pieces that all hold bytes.

    A symbol without any becomes a label on the piece that begins where it is.
    """
    named = {s.addr for s in symbols}
    pieces: list[Piece] = []
    empty: list[Symbol] = []
    for sym in split_symbols(symbols, size):
        gap = sym.addr not in named
        named.discard(sym.addr)
        if not sym.size:
            empty.append(sym)
            continue
        pieces.append(Piece(sym, gap))
        for label in empty:
            pieces[-1].add(label.name, label.addr - sym.addr, label.mode, sym.segment == '.text')
        empty = []
    for label in empty:
        if pieces and label.addr == pieces[-1].end:
            pieces[-1].add(label.name, pieces[-1].size, label.mode, False)
    return pieces


def _join(pieces: list[Piece], words: list[int]) -> list[Piece]:
    """Keep every 4-byte reference in one piece, so that it can be relocated.

    A CSV may size a symbol too short (Ghidra's one-byte labels) or put one in
    the middle of a word. A piece then takes the unnamed bytes it needs, or the
    next symbol whole, whose name becomes a label.
    """
    out: list[Piece] = []

    def reach(start: int, end: int) -> int:
        i = bisect.bisect_left(words, end) - 1
        return words[i] + 4 if i >= 0 and words[i] >= start else end

    until = 0
    for piece in pieces:
        end = piece.end
        if not out or until <= piece.addr or piece.segment != out[-1].segment:
            out.append(piece)
            until = reach(piece.addr, end)
            continue
        last = out[-1]
        offset = piece.addr - last.addr
        code = piece.segment == '.text'
        for label in piece.labels.values():
            last.labels[label.name] = Label(label.name, label.offset + offset,
                                            label.thumb, label.code)
        if not piece.gap:
            last.add(piece.name, offset, piece.mode, code)
            last.size += piece.size
            until = max(until, reach(piece.addr, end))
            continue
        last.size = min(until, end) - last.addr
        if until < end:
            out.append(Piece(Symbol(until, f'{until:08x}', '$d', end - until, piece.segment),
                             True))
            until = reach(until, end)
    return out


# --- The other binaries ------------------------------------------------------

class Binaries:
    """Every binary of a project as an `Image`, read when first asked for.

    A step for one binary loads only that one (`ProjectConfig.load`), but its
    imports are named from the others.
    """

    def __init__(self, config: ProjectConfig):
        self.config = config
        self.static: CRO | None = None
        self.static_bytes = b''
        self._code: Path | None = None
        self._files: dict[str, Path] = {}  # by module name
        self._images: dict[str, Image | None] = {}
        self._tables: dict[str, CRO] = {}
        #: Modules whose symbols were wanted and are not there.
        self.missing: dict[str, str] = {}
        for path in sorted(config.originals):
            if '.cro' in path.name:
                self._files[_module_name(path)] = path
            elif path.suffix.lower() == '.crs':
                self.static_bytes = path.read_bytes()
                self.static = CRO.from_reader(BinaryReader(path.name, self.static_bytes))
            elif 'code' in path.name.lower():
                self._code = path

    def modules(self) -> list[str]:
        """The names of the modules there are."""
        return list(self._files)

    def of(self, bin_name: str) -> Image:
        """A binary of the project, by its file name."""
        binary = self.config.binaries[bin_name]
        module = binary.binary.name if isinstance(binary.binary, CRO) else STATIC_MODULE
        if self._images.get(module) is None:
            self._images[module] = self._load(bin_name, binary, self.config.symbols[bin_name],
                                              self.config.markers.get(bin_name, []))
        return self._images[module]

    def tables(self, module: str) -> CRO | None:
        """A module's tables; those of code.bin are in `static.crs`."""
        if module == STATIC_MODULE:
            return self.static
        if module not in self._tables:
            path = self._files.get(module)
            if path is None:
                return None
            known = self.config.binaries.get(path.name)
            self._tables[module] = (known.binary if known else
                                    CRO.from_reader(BinaryReader.from_path(path)))
        return self._tables[module]

    def image(self, module: str) -> Image | None:
        """The binary with a module name; None without its file, tables or CSV."""
        if module in self._images:
            return self._images[module]
        self._images[module] = None
        path = self._code if module == STATIC_MODULE else self._files.get(module)
        tables = self.tables(module)
        if tables is None:
            self.missing[module] = ('static.crs is not in orig/' if module == STATIC_MODULE
                                    else 'the module is not in orig/')
            return None
        if path is None:
            self.missing[module] = 'code.bin is not in orig/'
            return None
        symbols = self.config.working_dir / SYMBOLS_DIR / f'{path.name}.csv'
        if not symbols.is_file():
            self.missing[module] = f'there is no {SYMBOLS_DIR}/{symbols.name}'
            return None
        if path.name in self.config.binaries:
            return self.of(path.name)
        binary = (CTRBinary(path.name, path.read_bytes(), self.config.exheader)
                  if module == STATIC_MODULE else CTRBinary(path.name, tables))
        # What there is to say about that CSV is said when it is loaded for itself.
        with contextlib.redirect_stdout(io.StringIO()):
            self._images[module] = self._load(path.name, binary,
                                              *load_symbol_file(symbols, binary))
        return self._images[module]

    def _load(self, bin_name: str, binary: CTRBinary, symbols: list[Symbol],
              markers: list[Symbol]) -> Image:
        tables = binary.binary if isinstance(binary.binary, CRO) else self.static
        return Image(binary, symbols, markers, tables,
                     _read_rows(relocs_file(self.config, bin_name)))


def _module_name(path: Path) -> str:
    """A CRO's name for itself, read without parsing the rest."""
    with path.open('rb') as f:
        f.seek(0xC0)
        off, size = struct.unpack('<II', f.read(8).ljust(8, b'\0'))
        f.seek(off)
        return f.read(size).rstrip(b'\0').decode('utf-8', 'replace')


def relocs_file(config: ProjectConfig, bin_name: str) -> Path:
    """Where a binary's further references are listed, if it has any."""
    return config.working_dir / RELOCS_DIR / f'{bin_name}.csv'


def _read_rows(path: Path) -> list[_Row]:
    """The rows of a `relocs/` CSV, those that cannot be read marked so."""
    if not path.is_file():
        return []
    reader = csv.DictReader(path.read_text(encoding='utf-8-sig').splitlines())
    absent = [c for c in _ROW_COLUMNS if c not in (reader.fieldnames or [])]
    if absent:
        raise PipelineError(f"{RELOCS_DIR}/{path.name} has no {', '.join(absent)} column. Its "
                            f"header is Location,Type,Target,Addend.")
    rows = []
    for fields in reader:
        extra = fields.pop(None, None)
        values = {k: (v or '').strip() for k, v in fields.items()}
        row = _Row(reader.line_num, ','.join([*values.values(), *(extra or [])]),
                   kind=values['Type'], target=values['Target'])
        rows.append(row)
        location = _HEX.fullmatch(values['Location'])
        addend = values.get('Addend') or '0'
        size = _HEX.fullmatch(addend.removeprefix('-'))
        if extra:
            row.error = 'has more fields than the header'
        elif location is None:
            row.error = f"has no valid Location: '{values['Location']}' is not hex"
        elif row.kind not in ROW_TYPES:
            row.error = (f"has an unknown type '{row.kind}'; the types are "
                         f"{', '.join(ROW_TYPES)}")
        elif size is None:
            row.error = f"has no valid Addend: '{addend}' is not hex"
        else:
            row.location = int(location[1], 16)
            row.addend = int(size[1], 16) * (-1 if addend.startswith('-') else 1)
    return rows


# --- The references ----------------------------------------------------------

@dataclass(frozen=True)
class Reference:
    """One relocation to write, and what it means."""
    loc: int         # offset of the relocated bytes
    rtype: int
    symbol: str
    addend: int
    value: int       # the address it reaches in situ, Thumb bit included
    table: bool      # whether a CRO table lists it

    def shown(self) -> str:
        """What it refers to, for messages."""
        return f'{self.symbol}+{self.addend:#x}' if self.addend else self.symbol


@dataclass
class References:  # pylint: disable=too-many-instance-attributes
    """Everything known of one binary's references."""
    binaries: Binaries
    bin_name: str
    image: Image = field(init=False)
    found: list[Reference] = field(default_factory=list)
    #: Offsets the tables list that keep their plain bytes, and why.
    plain: dict[int, str] = field(default_factory=dict)
    #: The absolute symbols that stand for imports.
    imports: dict[str, ObjectSymbol] = field(default_factory=dict)
    #: Imports known by address alone, and rows that say there is no reference.
    by_address: int = 0
    nones: list[_Row] = field(default_factory=list)

    def __post_init__(self):
        self.image = self.binaries.of(self.bin_name)
        tables = self.image.tables
        self._ranges = {m.name.obj: i for i, m in enumerate(
            tables.import_module_table.obj if tables else [])}
        self._unknown: dict[str, int] = {}
        #: `{place: what the table says}` for the rows to be compared with.
        self._listed = {p.loc: p for p in self.image.pointers}
        for pointer in self.image.pointers:
            self._add_pointer(pointer)
        self._add_rows()
        self.found.sort(key=lambda r: r.loc)
        self.by_loc = {r.loc: r for r in self.found}
        self._check_names()

    @property
    def restored(self) -> list[Reference]:
        """The pointers whose words in the file are not what they refer to.

        The loader fills them in: until then a module holds zero, and code.bin
        the address of the handler for unresolved imports.
        """
        return [r for r in self.found if r.table]

    def _add_pointer(self, pointer: _Pointer):
        """One place from the CRO tables."""
        home = self.image.find(pointer.loc)
        if pointer.rtype not in _TABLE_POINTERS:
            self.plain[pointer.loc] = f'of type {RelocationType(pointer.rtype).name}'
        elif home is None or home[1] + 4 > home[0].size:
            self.plain[pointer.loc] = 'across the end of a segment'
        elif pointer.source is not None:
            symbol, addend, value = self._import(pointer.source, pointer.addend)
            self.found.append(Reference(pointer.loc, _ABS32, symbol, addend, value, True))
        elif pointer.target is None or (hit := self.image.find(*pointer.target)) is None:
            self.plain[pointer.loc] = 'to an address outside every segment'
        else:
            label, addend = _pointer(*hit)
            self.found.append(Reference(pointer.loc, _ABS32, self._label(hit[0], label), addend,
                                        self.image.base + pointer.target[0], True))

    @staticmethod
    def _label(piece: Piece, label: Label | None) -> str:
        """The name to refer to in this binary, defined if it was not yet."""
        if label is None:
            return piece.name
        piece.labels.setdefault(label.name, label)
        return label.name

    # --- Imports ---

    def range_of(self, module: str) -> int:
        """The address a module's offsets count from in this binary's link."""
        if module == STATIC_MODULE:
            return 0x100000
        index = self._ranges.setdefault(module, len(self._ranges))
        return _MODULE_RANGE + index * _MODULE_STRIDE

    def exported(self, name: str) -> tuple[str, SegmentOffset] | None:
        """The module that exports a name, code.bin first, and where it is there."""
        for module in (STATIC_MODULE, *self.binaries.modules()):
            tables = self.binaries.tables(module)
            for entry in tables.named_export_table.obj if tables else []:
                if entry.name.obj == name:
                    return module, entry.seg_off
        return None

    def _import(self, source: Import, addend: int) -> tuple[str, int, int]:
        """`(symbol, addend, value)` of a pointer to an import."""
        module, target = source.module, source.target
        if source.name is not None:
            found = self.exported(source.name)
            if found is None:
                self.binaries.missing.setdefault(f"'{source.name}'", 'no module here exports it')
                return self._by_address(f'*:{source.name}', self._stand_in(source.name), addend)
            module, target = found
        image = self.binaries.image(module)
        tables = self.binaries.tables(module)
        if source.index is not None:
            exports = tables.indexed_export_table.obj if tables else []
            if source.index >= len(exports):
                name = f'{module}:#{source.index}'
                return self._by_address(name, self._stand_in(name), addend)
            target = exports[source.index]

        place = image.segment_place(target) if image else None
        hit = image.find(*place) if place else None
        if hit is None:
            return self._by_address(*self._unnamed(module, target, image, place), addend)
        piece, offset = hit
        start = self.range_of(module) + piece.addr
        label, rest = _pointer(piece, offset + addend)
        name = f'{module}:{label.name if label else piece.name}'
        thumb = label is None and piece.thumb
        code = label is None and piece.segment == '.text'
        self.imports[name] = ObjectSymbol(name, start | thumb, 0,
                                          STT_FUNC if code else STT_OBJECT, SHN_ABS)
        return name, rest, start + offset + addend

    def _by_address(self, name: str, value: int, addend: int) -> tuple[str, int, int]:
        """An import that has no name of its own, only a place."""
        self.by_address += 1
        self.imports[name] = ObjectSymbol(name, value, 0, STT_OBJECT, SHN_ABS)
        return name, addend, value + addend

    def _unnamed(self, module: str, target: SegmentOffset, image: Image | None,
                 place: tuple[int, bool] | None) -> tuple[str, int]:
        """`(name, value)` for a place in a module whose symbols are not here."""
        if image and place:
            return (f'{module}:{image.location(*place):08x}', self.range_of(module) + place[0])
        tables = self.binaries.tables(module)
        seg = tables.segment(target.index) if tables else None
        if module == STATIC_MODULE and seg is not None:
            return f'{module}:{seg.off + target.off:08x}', seg.off + target.off
        return (f'{module}:{target.index}+{target.off:x}',
                self.range_of(module) + target.index * _UNKNOWN_SEGMENT_STRIDE + target.off)

    def _stand_in(self, name: str) -> int:
        """An address of its own for something whose place is not known at all."""
        index = self._unknown.setdefault(name, len(self._unknown))
        return self.range_of('*') + index * 0x1000

    # --- relocs/<binary>.csv ---

    def _add_rows(self):
        """Every row of the CSV, or an error that lists the bad ones."""
        taken: dict[int, _Row] = {}
        errors = []
        for row in self.image.rows:
            error = row.error or self._add_row(row, taken)
            if error:
                errors.append(f'row {row.line} ({row.text}) {error}')
        if errors:
            head = (f"{len(errors)} bad row{'' if len(errors) == 1 else 's'} in "
                    f"{RELOCS_DIR}/{self.bin_name}.csv:")
            raise PipelineError('\n'.join([head, *listing(errors, '    ', 20)]))

    def _add_row(self, row: _Row, taken: dict[int, _Row]) -> str:
        """Check one row and add what it says; returns what is wrong with it."""
        image = self.image
        place = image.place(row.location - image.base)
        if place is None or place[1] or place[0] + 4 > image.size:
            return f'is not in the bytes of {self.bin_name}'
        loc = place[0]
        other = next((taken[b] for b in range(loc, loc + 4) if b in taken), None)
        if other is not None:
            what = 'repeats' if other.location == row.location else 'overlaps'
            return f'{what} row {other.line}'
        taken.update(dict.fromkeys(range(loc, loc + 4), row))
        return self._add_checked(row, loc)

    def _add_checked(self, row: _Row, loc: int) -> str:
        """The rest of `_add_row`: what the row says of its place."""
        image = self.image
        listed = next((self._listed[b] for b in range(loc - 3, loc + 4) if b in self._listed),
                      None)
        rtype = ROW_TYPES[row.kind]
        if listed is not None and rtype != _ABS32:
            return f'contradicts the CRO tables, which have {self._says(listed)}'
        if row.kind == 'NONE':
            self.nones.append(row)
            return ''

        target = image.names.get(row.target)
        if target is None:
            return f"has an unknown target: {SYMBOLS_DIR}/{self.bin_name}.csv has no '{row.target}'"
        sym, bss = target
        dest = sym.addr + row.addend
        if rtype == _ABS32 and (listed is not None or image.module):
            return self._compare(loc, dest, bss, listed)
        if rtype in PC_BIAS:
            return self._add_branch(loc, rtype, row, dest)
        return self._add_word(loc, rtype, row, sym, bss)

    def _says(self, listed: _Pointer) -> str:
        """What a table says of a place, for an error."""
        ref = next((r for r in self.found if r.loc == listed.loc), None)
        at = self.image.location(listed.loc)
        if ref is None:
            return f'an entry at {at:08x}'
        return f'a pointer to {ref.shown()} at {at:08x}'

    def _compare(self, loc: int, dest: int, bss: bool, listed: _Pointer | None) -> str:
        """A pointer the tables cover: they are complete, so it must agree."""
        if listed is None:
            return "contradicts the CRO tables, which list every pointer and have none there"
        bits = self._thumb_bits(dest, bss)
        if listed.loc == loc and listed.target in [(dest + bit, bss) for bit in bits]:
            return ''
        return f'contradicts the CRO tables, which have {self._says(listed)}'

    def _thumb_bits(self, dest: int, bss: bool) -> tuple[int, ...]:
        """What bit 0 of a pointer to `dest` adds; either, if the CSV does not
        say what is there."""
        mode = self.image.mode_at(dest, bss)
        return (0, 1) if mode is None else (1,) if mode == '$t' else (0,)

    def _add_word(self, loc: int, rtype: int, row: _Row, sym: Symbol, bss: bool) -> str:
        """An ABS32 or REL32 row."""
        image = self.image
        dest = sym.addr + row.addend
        have = struct.unpack_from('<I', image.binary.data, loc)[0]
        origin = image.base if rtype == _ABS32 else -loc
        bits = self._thumb_bits(dest, bss)
        bit = next((b for b in bits if (dest + b + origin) & 0xFFFFFFFF == have), None)
        if bit is None:
            want = (dest + bits[0] + origin) & 0xFFFFFFFF
            hint = ''
            if have ^ want == 1:
                hint = (' (they differ in the Thumb bit: the symbol CSV has '
                        + ('Thumb code' if bits[0] else 'no Thumb code') + ' there)')
            return f'has a wrong value: the word there is {have:08x}, not {want:08x}{hint}'
        home = image.find(loc)
        if home is None or home[1] + 4 > home[0].size:
            return 'is cut in two by the end of a segment'
        piece, offset = self._aim(sym, row.addend, bss)
        label, addend = _pointer(piece, offset + bit)
        self.found.append(Reference(loc, rtype, self._label(piece, label), addend,
                                    image.base + dest + bit, False))
        return ''

    def _aim(self, sym: Symbol, addend: int, bss: bool) -> tuple[Piece, int]:
        """The piece a pointer moves with, and the offset from its start.

        Inside the target, that is the piece holding the byte: another symbol
        may begin within the target and own it. Unnamed bytes past the target
        belong to their own piece. Anywhere else -- one past the end, before the
        start, a biased base -- the row says it is measured from the target.
        """
        dest = sym.addr + addend
        hit = self.image.find(dest, bss)
        inside = 0 <= addend < max(sym.size, 1)
        if hit is not None and (inside or (addend > 0 and hit[0].gap and hit[1] < hit[0].size)):
            return hit
        if addend == sym.size and (last := self.image.find(dest - 1, bss)) is not None:
            return last[0], last[1] + 1
        piece, offset = self.image.find(sym.addr, bss)
        return piece, offset + addend

    def _add_branch(self, loc: int, rtype: int, row: _Row, dest: int) -> str:
        """A CALL, JUMP24 or THM_CALL row."""
        image = self.image
        decoded = _decode_branch(rtype, image.binary.data[loc:loc + 4], loc)
        if isinstance(decoded, str):
            return decoded
        reach, thumb = decoded
        if reach != dest:
            return (f'has a wrong value: the branch there goes to {image.location(reach):08x}, '
                    f'not {image.location(dest):08x}')
        mode = image.mode_at(dest)
        if mode == ('$a' if thumb else '$t'):
            return (f"has a wrong target: the branch there goes to {'Thumb' if thumb else 'ARM'} "
                    f"code, and the symbol CSV has {'ARM' if thumb else 'Thumb'} code at "
                    f"{row.target}{f'+{row.addend:#x}' if row.addend else ''}")
        home, hit = image.find(loc), image.find(dest)
        if hit is None or home is None or home[1] + 4 > home[0].size:
            return 'is cut in two by the end of a segment'
        label, addend = _branch(*hit, thumb, rtype)
        self.found.append(Reference(loc, rtype, self._label(hit[0], label), addend,
                                    image.base + dest + thumb, False))
        return ''

    # --- The whole ---

    def _check_names(self):
        """Fail if two pieces define one name: a CSV may name a symbol as the
        split names unnamed bytes."""
        seen: dict[str, Piece] = {}
        for piece in [*self.image.pieces, *self.image.bss]:
            for name in (piece.name, *piece.labels):
                other = seen.setdefault(name, piece)
                if other is not piece:
                    raise PipelineError(
                        f"{SYMBOLS_DIR}/{self.bin_name}.csv names a symbol '{name}', which is "
                        f"what the split calls the unnamed bytes at that offset. Rename it.")

    def key(self) -> str:
        """A hash of all that the split of this binary depends on.

        What the other binaries call its imports is in here as the names
        themselves, so a change to one of their CSVs counts only if it changes
        one of those.
        """
        h = hashlib.sha256(self.image.binary.data)
        config = self.binaries.config
        for path in (config.working_dir / SYMBOLS_DIR / f'{self.bin_name}.csv',
                     relocs_file(config, self.bin_name)):
            h.update(hashlib.sha256(path.read_bytes() if path.is_file() else b'').digest())
        h.update(hashlib.sha256(self.binaries.static_bytes).digest())
        for piece in [*self.image.pieces, *self.image.bss]:
            h.update(f'{piece.addr} {piece.size} {piece.name} {piece.segment} '
                     f'{[*piece.labels.values()]}\n'.encode())
        for ref in self.found:
            h.update(f'{ref}\n'.encode())
        h.update(f'{sorted(self.imports.items())}'.encode())
        return h.hexdigest()

    def summary(self) -> str:
        """How many references there are, by source, and how many are not written."""
        tables = len(self.restored)
        parts = [f'{tables:,} from the CRO tables',
                 f'{len(self.found) - tables:,} from {RELOCS_DIR}/']
        line = (f"{len(self.found):,} references ({', '.join(parts)}), "
                f"{len(self.plain):,} left as plain bytes")
        return line + (f", {self.by_address:,} to imports without a name" if self.by_address
                       else '')

    def report(self):
        """Warn about rows that rule a reference out and places left as they were."""
        if self.nones:
            warn(f"{RELOCS_DIR}/{self.bin_name}.csv: {len(self.nones):,} row(s) say there is no "
                 f"reference (NONE):", listing([f'row {r.line} ({r.text})' for r in self.nones],
                                               '    ', 10))
        if self.plain:
            warn(f"{self.bin_name}: {len(self.plain):,} pointer(s) in the CRO tables are left as "
                 f"plain bytes:", listing([f'{self.image.location(loc):08x} is {why}'
                                           for loc, why in sorted(self.plain.items())],
                                          '    ', 10))


def _decode_branch(rtype: int, code: bytes, loc: int) -> tuple[int, bool] | str:
    """`(offset reached, whether it is Thumb code)` of the branch in `code`, or
    why it is not one of that type."""
    reach = loc + PC_BIAS[rtype] + implicit_addend(rtype, code)
    if rtype == RelocationType.R_ARM_THM_PC22:
        high, low = struct.unpack('<HH', code)
        if loc % 2 or high & 0xF800 != 0xF000 or low & 0xF800 not in (0xF800, 0xE800):
            return 'has a wrong type: there is no Thumb bl or blx there'
        return (reach, True) if low & 0x1000 else (reach & ~3, False)
    word = struct.unpack('<I', code)[0]
    cond = word >> 28
    if loc % 4 or word & 0x0E000000 != 0x0A000000:
        return 'has a wrong type: there is no ARM branch there'
    # As the ARM ELF ABI has it: only an unconditional bl can become a blx.
    call = cond == 0xF or word >> 24 == 0xEB
    if call != (rtype == RelocationType.R_ARM_CALL):
        return ('has a wrong type: an unconditional bl or blx is CALL' if call else
                'has a wrong type: a b, or a bl with a condition, is JUMP24')
    if cond == 0xF:
        return reach + (word >> 23 & 2), True
    return reach, False
