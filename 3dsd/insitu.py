"""The in-situ rebuild: matching compiled code linked where the original had it.

`build --in-situ` relinks each original binary from its split, with one
change: where objdiff scores a function or data object at exactly 100%, the
split's original bytes give way to the compiled ones. The linker then resolves
every reference the compiled code makes, at the real addresses, and the result
has to be the original again, byte for byte. That tests 3dsd and the claim
that each of those functions matches.

What is swapped is decided by objdiff's report alone, never by looking at
whether the bytes come out right: that would make the final check pass by
definition. A matching function is left out only when it cannot be linked in
place at all -- it calls something the symbol CSV does not name, say -- and
each of those is reported with its reason.

The compiled bytes are cut from the objdiff base (`ld -r` over the project's
objects), because that is the copy objdiff scored. The base may hold one
function in several sections -- its code apart from its literal pools, see
datasplit.py -- and the target was laid out the same way, so each stretch of
a base section goes to the address of the target piece it was scored against.

The words the CRO tables list are the loader's to fill in, so the file does not
say what they refer to: a module holds zero there. The link gives each its real
value -- an import has an address of its own too, see references.py -- which is
compared with what the table says and only then put back to what the file holds.
objdiff cannot see such a pointer, so this is the one check it gets.
"""

import bisect
import contextlib
import hashlib
import io
import json
import shutil
import struct
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .compiler import global_symbols
from .config import ProjectConfig
from .ctrtype import CRO
from .datasplit import SPLIT_FROM, pool_section, split_sections_of
from .elf import ELF, SHN_ABS, STT_FUNC, STT_OBJECT, ObjectSymbol, TargetReloc
from .objdiff import base_objects, cut_pools, has_base, target_symbols
from .references import Binaries, Image, Piece, Reference, References
from .reloc import (
    ARM_BRANCHES,
    PC_BIAS,
    STT_SECTION,
    BaseObject,
    BaseReloc,
    RelocRecovery,
    encode,
    read_base,
)
from .split import IMPORTS_OBJECT, object_path, split_is_current
from .util import (
    PipelineError,
    RelocationType,
    Symbol,
    listing,
    posix,
    sanitize,
    warn,
)

_PACKAGE_DIR = Path(__file__).parent
_LINKER_LD = _PACKAGE_DIR / 'linker.ld'

_POINTERS = (RelocationType.R_ARM_ABS32, RelocationType.R_ARM_TARGET1)

#: How far each branch reaches either way from its pc.
_BRANCH_RANGE = {
    **dict.fromkeys(ARM_BRANCHES, 1 << 25),
    RelocationType.R_ARM_THM_PC22: 1 << 22,
    RelocationType.R_ARM_THM_JUMP11: 1 << 11,
    RelocationType.R_ARM_THM_JUMP8: 1 << 8,
}


class _LeftOutError(Exception):
    """A matching symbol that cannot be linked in place.

    `reason` is shared by every symbol left out for it, and so has them for
    its subject ("refer to ..."); `detail` is this one's own.
    """

    def __init__(self, reason: str, detail: str = ''):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class _Stretch:
    """Bytes of one base section that go to one place in the binary."""
    addr: int    # binary offset
    size: int
    shndx: int
    offset: int  # in the base section


@dataclass
class _Piece:
    """Compiled bytes ready to link at `addr`, with their relocations."""
    addr: int
    data: bytearray
    segment: str
    owner: str
    kind: str
    relocs: list[TargetReloc] = field(default_factory=list)


@dataclass(frozen=True)
class _Place:
    """An address a relocation refers to, by a name if the CSV has one."""
    addr: int
    thumb: bool
    code: bool
    name: str = ''

    @property
    def label(self) -> str:
        """The symbol it is linked through. Without a name, one no source can have."""
        return self.name or f'{self.addr:08x}.in-situ' + ('.thumb' if self.thumb else '')


class _Selection:  # pylint: disable=too-many-instance-attributes
    """Chooses one binary's matching symbols and prepares them for the link."""

    def __init__(self, config: ProjectConfig, bin_name: str, base: BaseObject,
                 scores: dict[str, set[str]], refs: References):
        binary = config.binaries[bin_name]
        self.refs = refs
        self.base = base
        self.scores = scores
        self.module = isinstance(binary.binary, CRO)
        # Tables that list nothing at all cannot say what a pointer should be.
        self.listed = not self.module or bool(refs.image.pointers)
        self.base_addr = binary.base_addr
        # A module's data segment is not rebuilt (recreate.py).
        self.limit = binary.text_size if self.module else len(binary.data)
        self.split = refs.image.pieces
        self.starts = [s.addr for s in self.split]

        # Only an object with a section of its own in the base is scored alone.
        data = {sanitize(name): section.partition(':')[0]
                for name, section in split_sections_of(base.names).items()}
        csv, marks, syms = target_symbols(config, bin_name, base, data)
        syms, _ = cut_pools(syms, marks, set(base.names))
        self.recovery = RelocRecovery(binary.data, csv, base, binary.base_addr,
                                      pointers=not self.module)
        self.sections: dict[str, list[Symbol]] = {}
        self.functions: dict[str, Symbol] = {}
        for sym in syms:
            if ':' in sym.segment:
                self.sections.setdefault(sym.segment, []).append(sym)
            elif sym.segment == '.text':
                self.functions[sym.name] = sym

        self.pieces: list[_Piece] = []
        self.places: dict[str, _Place] = {}
        self.used: dict[str, list[str]] = {'function': [], 'data': []}
        self.left: list[dict[str, str]] = []
        self.wrong: list[_Wrong] = []

    def run(self):
        """Prepare everything objdiff scores at 100%."""
        for name in sorted(self.scores['functions']):
            self._take('function', name, self._function)
        for name, section in sorted(split_sections_of(self.base.names).items()):
            if section in self.scores['sections'] and section.partition(':')[0] in SPLIT_FROM:
                self._take('data', name, lambda _, sec=section: self._section(sec))

    def _take(self, kind: str, name: str, find):
        try:
            places: dict[str, _Place] = {}
            pieces = [self._piece(kind, name, run, places) for run in _runs(find(name))]
        except _LeftOutError as e:
            self.left.append({'kind': kind, 'name': name, 'reason': e.reason,
                              'detail': e.detail})
            return
        self.pieces += pieces
        self.places.update(places)
        self.used[kind].append(name)

    # --- Where the bytes come from and go ---

    def _function(self, name: str) -> list[_Stretch]:
        """A function's code and its literal pools, together."""
        code = f'.text:{name}'
        if self.base.section(code) is not None:
            found = self._section(code)
        else:
            twin = self.base.twin(name, '.text')
            sym = self.functions.get(name)
            if twin is None or sym is None:
                raise _LeftOutError('could not be found again in the objdiff base')
            _check_size(twin.size, sym.size)
            found = [_Stretch(sym.addr, sym.size, twin.shndx, twin.start)]
        pool = pool_section(name)
        compiled, labelled = self.base.section(pool) is not None, pool in self.sections
        if compiled and not labelled:
            raise _LeftOutError('have a literal pool the symbol CSV does not label')
        if labelled and pool not in self.scores['sections']:
            raise _LeftOutError('have a literal pool that is not at 100%')
        return found + (self._section(pool) if labelled else [])

    def _section(self, name: str) -> list[_Stretch]:
        """A split section, laid over the target pieces it was scored against."""
        shndx = self.base.section(name)
        parts = sorted(self.sections.get(name, []), key=lambda s: s.addr)
        if shndx is None or not parts:
            raise _LeftOutError('could not be found again in the objdiff base')
        _check_size(len(self.base.contents[shndx] or b''), sum(p.size for p in parts))
        out: list[_Stretch] = []
        offset = 0
        for part in parts:
            # Parts that adjoin are one stretch: a word may span two labels.
            if out and out[-1].addr + out[-1].size == part.addr:
                last = out[-1]
                out[-1] = _Stretch(last.addr, last.size + part.size, shndx, last.offset)
            elif part.size:
                out.append(_Stretch(part.addr, part.size, shndx, offset))
            offset += part.size
        return out

    def _piece(self, kind: str, owner: str, run: list[_Stretch],
               places: dict[str, _Place]) -> _Piece:
        """One unbroken run of a symbol's stretches, as an object to link."""
        piece = _Piece(run[0].addr, bytearray(), self._segment(run), owner, kind)
        for stretch in run:
            self._fill(piece, stretch, places)
        return piece

    def _fill(self, piece: _Piece, stretch: _Stretch, places: dict[str, _Place]):
        """Add a stretch's bytes and relocations, resolved for its address."""
        start, end = stretch.offset, stretch.offset + stretch.size
        content = (self.base.contents[stretch.shndx] or b'')[start:end]
        before = len(piece.data)
        piece.data += content
        for rel in self.base.relocs_between(stretch.shndx, start - 3, end):
            if rel.rtype in (RelocationType.R_ARM_NONE, RelocationType.R_ARM_V4BX):
                continue  # markers: they change no bytes
            offset = rel.offset - start
            size = 2 if rel.rtype in (RelocationType.R_ARM_THM_JUMP11,
                                      RelocationType.R_ARM_THM_JUMP8) else 4
            if offset < 0 and offset + size <= 0:
                continue
            if offset < 0 or offset + size > stretch.size:
                raise _LeftOutError('have a reference cut in two by the symbol CSV')
            if not self.listed and rel.rtype in _POINTERS:
                piece.data[before + offset:before + offset + 4] = bytes(4)
                continue
            code = content[offset:offset + size]
            site = stretch.addr + offset
            if self.module and rel.rtype in _POINTERS and self._disagrees(piece, rel, site):
                continue
            place, addend = self._resolve(rel, site, code)
            if addend != rel.addend:
                piece.data[before + offset:before + offset + size] = encode(rel.rtype, code, addend)
            places[place.label] = place
            piece.relocs.append(TargetReloc(before + offset, rel.rtype, place.label))

    def _disagrees(self, piece: _Piece, rel: BaseReloc, site: int) -> bool:
        """Whether a module's pointer is not the one the CRO tables have there.

        In a function that is an error, noted for the end. Data keeps its
        original bytes instead: a vtable of a class whose sources are not
        finished commonly has slots that do not match yet. What cannot be told
        either way is left to `_resolve`.
        """
        ref = self.refs.by_loc.get(site)
        if site in self.refs.plain:
            raise _LeftOutError('have a pointer into a binary that is missing')
        if ref is None or not ref.table:
            listed = 'a pointer at all'
        elif rel.sym.kind == STT_SECTION or not rel.sym.name:
            if not self._other_content(rel, ref):
                return False
            listed = ref.shown()
        else:
            place = self._named(rel, site)
            if place is None or self._value(place, rel.addend) == ref.value:
                return False
            listed = ref.shown()
        named = self.base.named_at(rel.sym.shndx, rel.reach()) \
            if rel.sym.kind == STT_SECTION or not rel.sym.name else (rel.sym, rel.addend)
        if named is None:
            linked = f'{self.base.names[rel.sym.shndx]}+{rel.reach():#x}'
        else:
            linked = named[0].name + (f'+{named[1]:#x}' if named[1] else '')
        inner = site - piece.addr
        if piece.kind == 'data':
            raise _LeftOutError('have a pointer other than the CRO tables do',
                                f'+{inner:#x}: {linked}, not {listed}')
        self.wrong.append(_Wrong(self.refs.image.location(site), piece.owner, inner,
                                 linked, listed))
        return True

    def _other_content(self, rel: BaseReloc, ref: Reference) -> bool:
        """Whether a reference through a section symbol is certainly not `ref`."""
        named = self.base.named_at(rel.sym.shndx, rel.reach())
        sym = self.recovery.csv.by_name.get(named[0].name) if named is not None else None
        if named is not None and sym is not None:
            place = self._place_of(sym)
            inner = named[1] & ~1 if place.thumb else named[1]
            return self._value(place, inner) != ref.value
        if ref.symbol in self.refs.imports:
            return True  # what is in a section of the source is in this module
        if named is not None:
            return False
        # A string literal: compared through its NUL.
        content, start = self.base.contents[rel.sym.shndx], rel.reach()
        reach = ref.value - self.base_addr
        end = content.find(b'\0', start) + 1 if content and start >= 0 else 0
        relocated = any(self.base.relocs_between(rel.sym.shndx, start - 3, end)) if end else True
        return not relocated and self.recovery.orig[reach:reach + end - start] != content[start:end]

    def _segment(self, run: list[_Stretch]) -> str:
        """The segment of the split objects a run replaces, which it must cover whole."""
        start, end = run[0].addr, run[-1].addr + run[-1].size
        if end > self.limit:
            raise _LeftOutError("are in a module's data segment, which is not rebuilt")
        first = bisect.bisect_left(self.starts, start)
        last = bisect.bisect_left(self.starts, end)
        inside = self.split[first:last]
        if (not inside or inside[0].addr != start
                or inside[-1].addr + inside[-1].size != end
                or len({s.segment for s in inside}) != 1):
            raise _LeftOutError('do not line up with the split')
        return inside[0].segment

    # --- What the references mean ---

    def _place_of(self, sym: Symbol) -> _Place:
        """Where a symbol of this binary is linked."""
        code = sym.segment == '.text' and sym.mode in ('$a', '$t')
        where = self.refs.image.place(sym.addr, sym.segment == '.bss')
        if where is None:
            raise _LeftOutError('refer to a symbol outside every segment', sym.name)
        return _Place(where[0], code and sym.mode == '$t', code, sym.name)

    def _original_pointer(self, site: int) -> int | None:
        """The binary offset the original's pointer at `site` holds, Thumb bit
        included; None if it holds none, or one to another module."""
        ref = self.refs.by_loc.get(site)
        if ref is not None and ref.table:
            return None if ref.symbol in self.refs.imports else ref.value - self.base_addr
        if self.module:
            return None
        return struct.unpack_from('<I', self.recovery.orig, site)[0] - self.base_addr

    def _named(self, rel: BaseReloc, site: int) -> _Place | None:
        """What a relocation against a name means in this binary.

        A name can be both a symbol here and one or more imports. Where the
        original has a pointer, the meaning that agrees with it is taken; if
        none does, the pointer is wrong, and `_disagrees` finds it so.
        """
        name = rel.sym.name
        sym = self.recovery.csv.by_name.get(name)
        ref = self.refs.by_loc.get(site)
        if rel.rtype not in _POINTERS or ref is None or not ref.table:
            sym = sym or self._stub(rel, site, name)
            if sym is not None:
                return self._place_of(sym)
            return next(self._imported(name), None) if rel.rtype in _POINTERS else None
        stub = self._stub(rel, site, name)
        places = [self._place_of(s) for s in (sym, stub) if s is not None]
        places += self._imported(name)
        return next((p for p in places if self._value(p, rel.addend) == ref.value),
                    places[0] if places else None)

    def _value(self, place: _Place, addend: int) -> int:
        return self.base_addr + place.addr + addend | place.thumb

    def _imported(self, name: str) -> Iterator[_Place]:
        """Every import a name can mean, at the address its module is given."""
        tables = self.refs.image.tables
        if tables is None:
            return
        modules = [m.name.obj for m in tables.import_module_table.obj]
        exported = self.refs.exported(name)
        if exported is not None:
            modules = [exported[0], *(m for m in modules if m != exported[0])]
        for module in modules:
            image = self.refs.binaries.image(module)
            if image is None:
                continue
            start = self.refs.range_of(module) - self.base_addr
            label = f'{module}:{name}.in-situ'
            if exported is not None and exported[0] == module:
                where = image.segment_place(exported[1])
                if where is not None:
                    thumb = image.mode_at(where[0] & ~1, where[1]) == '$t'
                    yield _Place(start + (where[0] & ~1 if thumb else where[0]), thumb, True,
                                 label)
            if name in image.names:
                sym, _ = image.names[name]
                code = sym.segment == '.text' and sym.mode in ('$a', '$t')
                yield _Place(start + sym.addr, code and sym.mode == '$t', code, label)

    def _resolve(self, rel: BaseReloc, site: int, code: bytes) -> tuple[_Place, int]:
        """What a relocation at `site` is linked against, and with which addend."""
        if rel.rtype not in _BRANCH_RANGE and rel.rtype not in _POINTERS:
            raise _LeftOutError('use a relocation type 3dsd does not link',
                                RelocationType(rel.rtype).name)
        if rel.sym.kind == STT_SECTION or not rel.sym.name:
            place, addend = self._resolve_section(rel, site)
        else:
            named = self._named(rel, site)
            if named is None:
                raise _LeftOutError('refer to a name that is not in the symbol CSV',
                                    rel.sym.name)
            place, addend = named, rel.addend
        if rel.rtype in _BRANCH_RANGE:
            return self._route(rel, site, code, place, addend)
        return place, addend

    def _stub(self, rel: BaseReloc, site: int, name: str) -> Symbol | None:
        """The import stub or veneer by which the original reaches `name` at `site`."""
        if rel.rtype in _POINTERS:
            reach = self._original_pointer(site)
            reach = None if reach is None else (reach - rel.addend) & ~1
        else:
            reach = self.recovery.branch_target(site, rel.rtype)
        return self.recovery.stub_for(name, reach) if reach is not None else None

    def _resolve_section(self, rel: BaseReloc, site: int) -> tuple[_Place, int]:
        """A reference through a section symbol: by name where there is one.

        What has none -- a string literal -- is taken to be the thing the
        original refers to at the same spot, once the two are seen to hold the
        same bytes.
        """
        where = f'{self.base.names[rel.sym.shndx]}+{rel.reach():#x}'
        named = self.base.named_at(rel.sym.shndx, rel.reach())
        sym = self.recovery.csv.by_name.get(named[0].name) if named is not None else None
        if named is not None and sym is not None:
            place, inner = self._place_of(sym), named[1]
            if place.thumb and rel.rtype in _POINTERS:
                inner &= ~1  # the linker adds the Thumb bit
            return place, inner - PC_BIAS.get(rel.rtype, 0)
        if named is not None:
            raise _LeftOutError('refer to a name that is not in the symbol CSV', named[0].name)
        if rel.rtype in _POINTERS:
            reach = self._original_pointer(site)
            if reach is not None and reach >= 0 and self.recovery.same_referent(rel, reach):
                return _Place(reach, False, False), 0
        raise _LeftOutError("refer to unnamed data that could not be confirmed in the original",
                            where)

    def _route(self, rel: BaseReloc, site: int, code: bytes, place: _Place,
               addend: int) -> tuple[_Place, int]:
        """A branch, through the original's veneer if it goes there by one.

        A branch the linker would have to make a veneer for is refused: the
        veneer would shift everything after it.
        """
        bias = PC_BIAS[rel.rtype]
        dest = place.addr + addend + bias
        direct = self.recovery.branch_target(site, rel.rtype)
        if direct is not None and direct != dest and self.recovery.through_veneer(direct) == dest:
            # `bx pc` is the Thumb veneer; the other shape is ARM.
            thumb = self.recovery.orig[direct:direct + 4] == b'\x78\x47\xc0\x46'
            place, addend, dest = _Place(direct, thumb, True), -bias, direct
        elif direct != dest and dest == place.addr:
            # A veneer of another shape is known by its name alone.
            stub = self._stub(rel, site, place.name)
            if stub is not None:
                place, dest = self._place_of(stub), stub.addr
        reach = dest - (site + bias)
        limit = _BRANCH_RANGE[rel.rtype]
        near = -limit <= reach < limit
        # `bl` becomes `blx` to change mode; no other branch can.
        switches = place.thumb == (rel.rtype in ARM_BRANCHES)
        always = rel.rtype == RelocationType.R_ARM_THM_PC22 or (
            rel.rtype == RelocationType.R_ARM_CALL and code[3] == 0xEB)
        if not near or (switches and not always):
            raise _LeftOutError('need a linker veneer the original does not have',
                                place.label)
        return place, addend


def _runs(stretches: list[_Stretch]) -> list[list[_Stretch]]:
    """Stretches grouped into runs with no gap between them: a function's code
    and the pools in its middle come from two sections but are one block."""
    runs: list[list[_Stretch]] = []
    for stretch in sorted(stretches, key=lambda s: s.addr):
        if runs and runs[-1][-1].addr + runs[-1][-1].size == stretch.addr:
            runs[-1].append(stretch)
        else:
            runs.append([stretch])
    return runs


def _check_size(compiled: int, original: int):
    if compiled != original:
        raise _LeftOutError('compile to another size than the original',
                            f'{compiled:#x} bytes, not {original:#x}')


# --- The report --------------------------------------------------------------

def _read_scores(report: Path, bin_name: str) -> dict[str, set[str]] | None:
    """The functions and sections objdiff scores at exactly 100%; None without a report."""
    try:
        units = json.loads(report.read_text()).get('units', [])
    except (OSError, json.JSONDecodeError):
        return None
    unit = next((u for u in units if u.get('name') == bin_name), {})
    return {kind: {item['name'] for item in unit.get(kind, [])
                   if 'name' in item and float(item.get('fuzzy_match_percent') or 0.0) == 100.0}
            for kind in ('functions', 'sections')}


def summary_path(config: ProjectConfig, bin_name: str) -> Path:
    """Where the link records what it took from source."""
    return config.link_dir / f'{bin_name}.in-situ.json'


def _read_summary(config: ProjectConfig, bin_name: str) -> dict:
    try:
        return json.loads(summary_path(config, bin_name).read_text())
    except (OSError, json.JSONDecodeError):
        return {}


# --- The link step -----------------------------------------------------------

def link_in_situ(folder: Path, bin_name: str, ld: Path, report: Path, output: Path) -> int:
    """Link one binary from its split and the compiled code that matches it.

    A ninja step (ninja.py). The choice is made here, when it runs, so that
    build.ninja depends on neither the objects nor their scores. If nothing it
    reads has changed the output is left alone, and the rule's `restat` spares
    the steps after it.
    """
    # The base link and the target have printed what there is to say already.
    with contextlib.redirect_stdout(io.StringIO()):
        config = ProjectConfig.load(folder, bin_name)
    refs = References(Binaries(config), bin_name)
    if not split_is_current(config, bin_name, refs):
        raise PipelineError(f"The split of {bin_name} is out of date; "
                            f"run '3dsd build . --in-situ' to redo it.")
    base_path = config.out_dir / 'objdiff_base' / bin_name
    scores = _read_scores(report, bin_name)
    key = _link_key(config, bin_name, base_path, ld, scores)
    if output.exists() and _read_summary(config, bin_name).get('key') == key:
        return 0

    data = config.binaries[bin_name].data
    chosen = None
    if scores is not None and has_base(base_path):
        base = read_base(base_path.read_bytes())
        if base is not None:
            with contextlib.redirect_stdout(io.StringIO()):
                chosen = _Selection(config, bin_name, base, scores, refs)
            chosen.run()
            if chosen.wrong:
                output.unlink(missing_ok=True)
                _print_wrong(config, bin_name, chosen.wrong)
                return 1

    output.parent.mkdir(parents=True, exist_ok=True)
    objects = _write_objects(config, bin_name, refs, chosen)
    rsp = output.with_name(output.name + '.rsp')
    rsp.write_text(''.join(f'"{posix(o)}"\n' for o in objects))
    base_addr = config.binaries[bin_name].base_addr
    # In code.bin .bss begins inside the file's last page, over its padding.
    bss = [f'-Tbss={base_addr + refs.image.bss_start:#x}', '--no-check-sections']
    result = subprocess.run(
        [str(ld), '--entry=0', '--no-warn-mismatch', '--use-blx', '-T', str(_LINKER_LD),
         # A module starts at 0x180, which is no page boundary.
         '-z', 'max-page-size=4', '-z', 'common-page-size=4',
         f'-Ttext-segment={base_addr:#x}', *(bss if refs.image.bss else []), f'@{rsp}',
         '-o', str(output),
         '-Map', f'{output}.map'], capture_output=True, text=True, check=False)
    sys.stderr.write(result.stderr)
    if result.returncode != 0:
        output.unlink(missing_ok=True)
        return result.returncode
    _check_layout(output, base_addr, len(data))
    wrong = _restore_words(output, refs, chosen)
    if wrong:
        output.unlink()
        _print_wrong(config, bin_name, wrong)
        return 1

    summary_path(config, bin_name).write_text(json.dumps({
        'key': key,
        'scored': scores is not None,
        'functions': chosen.used['function'] if chosen else [],
        'data': chosen.used['data'] if chosen else [],
        'left': chosen.left if chosen else [],
        'pieces': [[p.addr, len(p.data), p.owner, [[r.addr, r.symbol] for r in p.relocs]]
                   for p in chosen.pieces] if chosen else [],
    }, indent=1))
    return 0


def _link_key(config: ProjectConfig, bin_name: str, base: Path, ld: Path,
              scores: dict[str, set[str]] | None) -> str:
    """A hash of everything the link reads, this binary's scores among it."""
    h = hashlib.sha256()
    files = [base, config.split_dir / bin_name / '.split_stamp', ld,
             *sorted(_PACKAGE_DIR.glob('*.py')), _LINKER_LD]
    for file in files:
        h.update(hashlib.sha256(file.read_bytes() if file.exists() else b'').digest())
    h.update(json.dumps(scores and {k: sorted(v) for k, v in scores.items()}).encode())
    return h.hexdigest()


def _write_objects(config: ProjectConfig, bin_name: str, refs: References,
                   chosen: _Selection | None) -> list[Path]:
    """Every object to link, in address order, the compiled pieces written out.

    linker.ld lays objects end to end, so swapping some for others of the same
    size leaves everything after them where it was.
    """
    work = config.link_dir / f'{bin_name}.in-situ'
    if work.exists():
        shutil.rmtree(work)
    folder = config.split_dir / bin_name
    split = refs.image.pieces
    rest = [object_path(folder, s) for s in refs.image.bss]
    if refs.imports:
        rest.append(folder / IMPORTS_OBJECT)
    if chosen is None:
        return [object_path(folder, s) for s in split] + rest

    work.mkdir(parents=True)
    pieces = {p.addr: p for p in chosen.pieces}
    objects = []
    defined: dict[str, tuple[int, bool]] = {}
    for sym in refs.image.bss:
        _define(defined, sym)
    i = 0
    while i < len(split):
        sym = split[i]
        piece = pieces.get(sym.addr)
        if piece is None:
            objects.append(object_path(folder, sym))
            _define(defined, sym)
            i += 1
            continue
        # It defines whatever the split objects it stands in for do.
        labels = []
        while i < len(split) and split[i].addr < piece.addr + len(piece.data):
            inside = split[i]
            _define(defined, inside)
            labels += _labels(inside, inside.addr - piece.addr, piece.segment)
            i += 1
        objects.append(work / f'{sym.addr:08x}.o')
        ELF.from_symbols(bytes(piece.data), piece.segment, labels,
                         piece.relocs).write(objects[-1])
    objects += rest

    # Whatever no object above defines at its CSV address: the other names of
    # an address, veneers, literals, imports under the names sources use.
    absolute = []
    for label, place in sorted(chosen.places.items()):
        if label in defined:
            if defined[label] != (place.addr, place.thumb):
                raise PipelineError(f"{bin_name}: {label} is linked at "
                                    f"{defined[label][0] + chosen.base_addr:08x}, but the symbol "
                                    f"CSV has it at {place.addr + chosen.base_addr:08x}.")
            continue
        absolute.append(ObjectSymbol(label, chosen.base_addr + place.addr + place.thumb, 0,
                                     STT_FUNC if place.code else STT_OBJECT, SHN_ABS))
    if absolute:
        objects.append(work / 'symbols.o')
        ELF.from_symbols(b'', '.text', absolute, []).write(objects[-1])
    return objects


def _define(defined: dict[str, tuple[int, bool]], sym: Piece):
    """Note where a split object's names are."""
    defined[sym.name] = (sym.addr, sym.thumb)
    for label in sym.labels.values():
        defined[label.name] = (sym.addr + label.offset, label.thumb)


def _labels(sym: Piece, offset: int, segment: str) -> list[ObjectSymbol]:
    """What a split object defines, for a compiled piece that has it at `offset`."""
    code = segment == '.text' and sym.mode != '$d'
    own, *others = sym.symbols()
    return [ObjectSymbol(own.name, offset + (code and sym.thumb), sym.size,
                         STT_FUNC if code else STT_OBJECT),
            *(ObjectSymbol(x.name, offset + x.value, x.size, x.kind) for x in others)]


@dataclass(frozen=True)
class _Wrong:
    """A pointer that did not link to what the CRO tables say."""
    addr: int
    owner: str | None  # the compiled symbol it is in; None for original bytes
    inner: int         # its offset there
    linked: str
    listed: str


def _restore_words(linked: Path, refs: References, chosen: _Selection | None) -> list[_Wrong]:
    """Check the words the loader fills in, and put back what the file holds.

    A word the linker gave another value than the tables call for is a wrong
    pointer. It has to be found here: the file has the same bytes in the word
    whatever it refers to.
    """
    wanted = refs.restored
    if not wanted:
        return []
    out = bytearray(linked.read_bytes())
    original = refs.image.binary.data
    base_addr = refs.image.base
    sections = [(addr, addr + size, off - addr) for kind, addr, off, size in _loaded(out) if kind]
    starts = [s[0] for s in sections]
    pieces = sorted(chosen.pieces, key=lambda p: p.addr) if chosen else []
    wrong = []
    for ref in wanted:
        addr = base_addr + ref.loc
        at = addr + sections[bisect.bisect_right(starts, addr) - 1][2]
        have = struct.unpack_from('<I', out, at)[0]
        if have == ref.value & 0xFFFFFFFF:
            out[at:at + 4] = original[ref.loc:ref.loc + 4]
            continue
        i = bisect.bisect_right(pieces, ref.loc, key=lambda p: p.addr) - 1
        piece = pieces[i] if i >= 0 and ref.loc < pieces[i].addr + len(pieces[i].data) else None
        inner = ref.loc - piece.addr if piece else ref.loc
        named = next((_shown(r.symbol) for r in piece.relocs if r.addr == inner),
                     None) if piece else None
        wrong.append(_Wrong(refs.image.location(ref.loc), piece.owner if piece else None, inner,
                            named or f'the plain value {have:#x}', ref.shown()))
    linked.write_bytes(out)
    return wrong


def _shown(label: str) -> str:
    """A symbol as messages give it, without what makes a linker name unique."""
    return label.partition('.in-situ')[0]


def _print_wrong(config: ProjectConfig, bin_name: str, wrong: list[_Wrong]):
    """Name every wrong pointer, what it refers to and what it should."""
    with contextlib.redirect_stdout(io.StringIO()):
        sources = _Sources(config, bin_name)
    lines = [f"{w.addr:08x} {w.owner or 'original bytes'}, at +{w.inner:#x}: refers to {w.linked}, "
             f"not {w.listed}" + (f", from source: {sources.of(w.owner)}" if w.owner else '')
             for w in wrong]
    print(f"  WRONG POINTERS: {bin_name}")
    print(f"    {len(wrong):,} pointer(s) do not refer to what the CRO tables say. objdiff cannot "
          f"see this:")
    print('\n'.join(listing(lines, '      ', 500)))


def _loaded(data: bytes | bytearray) -> list[tuple[bool, int, int, int]]:
    """`(has bytes, address, file offset, size)` of each section in memory."""
    shoff = struct.unpack_from('<I', data, 0x20)[0]
    shnum = struct.unpack_from('<H', data, 0x30)[0]
    found = []
    for i in range(shnum):
        _, kind, flags, addr, off, size = struct.unpack_from('<6I', data, shoff + 0x28 * i)
        if flags & 2 and size:
            found.append((kind == 1, addr, off, size))
    return found


def _check_layout(linked: Path, base_addr: int, size: int):
    """Fail if the linker did not lay the sections end to end from the base address."""
    expected = base_addr
    for has_bytes, addr, _, length in _loaded(linked.read_bytes()):
        if not has_bytes:
            continue
        if addr != expected:
            break
        expected += length
    if expected != base_addr + size:
        raise PipelineError(f"{linked.name}: the linker laid out {expected - base_addr:#x} bytes "
                            f"from {base_addr:08x}, not {size:#x}; see {linked.name}.map.")


# --- Reporting ---------------------------------------------------------------

def print_summary(config: ProjectConfig):
    """What each binary took from source, and which matching symbols it did not."""
    plain = 0
    scored = True
    for name in config.binaries:
        summary = _read_summary(config, name)
        if not summary:
            continue
        scored = scored and summary['scored']
        left = summary['left']
        if not (summary['functions'] or summary['data'] or left):
            plain += 1
            continue
        print(f"  {name}: {_count(len(summary['functions']), len(summary['data']))} from source")
        if not left:
            continue
        functions = sum(item['kind'] == 'function' for item in left)
        print(f"    {_count(functions, len(left) - functions)} at 100% left as original:")
        reasons: dict[str, list[str]] = {}
        for item in left:
            detail = f" ({item['detail']})" if item['detail'] else ''
            reasons.setdefault(item['reason'], []).append(item['name'] + detail)
        for reason, names in sorted(reasons.items(), key=lambda r: -len(r[1])):
            print(f"      {reason} ({len(names):,}):")
            print('\n'.join(listing(names, '        ', 3)))
        print(f"      All of them: {config.rel(summary_path(config, name))}")
    if plain:
        print(f"  {plain} {'binary' if plain == 1 else 'binaries'} with nothing at 100%: "
              f"original bytes only")
    if not scored:
        warn("there are no objdiff scores, so only original bytes were linked. "
             "--in-situ needs objdiff-cli to tell which functions match.")


def _count(functions: int, data: int) -> str:
    return (f"{functions:,} function{'' if functions == 1 else 's'} and "
            f"{data:,} data object{'' if data == 1 else 's'}")


def print_mismatch(folder: Path, bin_name: str, original: bytes, built: bytes):
    """Name every symbol whose bytes differ, and where those bytes came from."""
    with contextlib.redirect_stdout(io.StringIO()):
        config = ProjectConfig.load(folder, bin_name)
        sources = _Sources(config, bin_name)
        image = Binaries(config).of(bin_name)
    binary = config.binaries[bin_name]
    # code.bin starts at its base address; a module's file offsets are its addresses.
    skip = binary.base_addr if isinstance(binary.binary, CRO) else 0
    if len(original) != len(built):
        print(f"    Size: {len(built):#x} bytes, not {len(original):#x}")
    compiled, plain = [], []
    for addr, size, name, refs in _regions(config, bin_name, image):
        ours, theirs = (b[skip + addr:skip + addr + size] for b in (built, original))
        if ours == theirs or (skip and addr >= binary.text_size):
            continue
        at = next((i for i, (a, b) in enumerate(zip(ours, theirs, strict=False)) if a != b),
                  min(len(ours), len(theirs)))
        line = f"{binary.base_addr + addr:08x} {name}, first at +{at:#x}"
        if refs is not None:
            to = next((f' (a reference to {_shown(label)})' for off, label in refs
                       if off <= at < off + 4), '')
            compiled.append(f"{line}{to}, from source: {sources.of(name)}")
        else:
            plain.append(f"{line}, from original bytes")
    if compiled:
        print(f"    {len(compiled):,} differ that objdiff scores at 100%:")
        print('\n'.join(listing(compiled, '      ', 500)))
    if plain:
        print(f"    {len(plain):,} differ among the original bytes:")
        print('\n'.join(listing(plain, '      ', 50)))
    if not compiled and not plain:
        print("    No symbol differs: the difference is outside the code.")


def _regions(config: ProjectConfig, bin_name: str,
             image: Image) -> Iterator[tuple[int, int, str, list | None]]:
    """`(offset, size, symbol, references)` for each piece linked, in order.

    `references` is None for original bytes, else `[offset, symbol]` pairs.
    """
    pieces = {addr: rest
              for addr, *rest in _read_summary(config, bin_name).get('pieces', [])}
    until = 0
    for sym in image.pieces:
        if sym.addr < until:
            continue
        if sym.addr in pieces:
            size, name, refs = pieces[sym.addr]
            until = sym.addr + size
            yield sym.addr, size, name, refs
        else:
            yield sym.addr, sym.size, sym.name, None


class _Sources:  # pylint: disable=too-few-public-methods
    """Finds the source file whose copy of a symbol the base link kept."""

    def __init__(self, config: ProjectConfig, bin_name: str):
        self.config = config
        self.found: dict[str, tuple[bool, bool, int, Path]] = {}
        for i, (obj, src) in enumerate(base_objects(config, bin_name)):
            for name, vague in global_symbols(obj).items():
                # A strong definition wins, a version's own over a shared one;
                # of several vague ones the linker keeps the first.
                rank = (vague, not config.is_own(src), i, src)
                self.found[name] = min(self.found.get(name, rank), rank)
        self.owners = config.get_source_map(bin_name)

    def of(self, name: str) -> str:
        if name in self.found:
            return self.config.rel(self.found[name][-1])
        owner = self.owners.get(sanitize(name))
        return self.config.rel(owner[0]) if owner else 'unknown source'
