"""The relocations in the split: where they come from and that they are right.

`Program` assembles a synthetic binary. That a relocation is right shows only
when something moves, so the split is linked with one piece made larger and
compared with the same program assembled anew with that much space in it.
See test_multi_version.py for the toolchain this needs.
"""

import importlib
import json
import re
import struct
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from test_in_situ import ARM, THUMB, InSituProject, function
from test_multi_version import CONFIG, GCC, OBJDIFF, REPO, ctrtype, util

config_module = importlib.import_module('3dsd.config')
references = importlib.import_module('3dsd.references')

BSS_AT = 0x8000      # from the base address, clear of anything that grows
GROW = 0x40
SEGMENTS = ('.text', '.rodata', '.data', '.bss')
SCRIPT = ('SECTIONS {{ . = {base:#x}; .text : {{ *(.text) }} .rodata : {{ *(.rodata) }} '
          '.data : {{ *(.data) }} .bss {bss:#x} : {{ *(.bss) }} }}')


def run(*args) -> str:
    return subprocess.run([str(a) for a in args], check=True, capture_output=True,
                          text=True).stdout


def ld(*args):
    run('arm-none-eabi-ld', '--use-blx', '--entry=0', '--no-check-sections', *args)


class Program:
    """An assembly program linked at `base`.

    `GROW_<x>` in the source is space that is empty unless `grow` is `<x>`.
    """

    def __init__(self, source: str, base: int, bss: int | None = None, grow: str = '',
                 externs: dict[str, int] | None = None):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            text = re.sub(r'GROW_(\w+)', lambda m: f'.space {GROW if m[1] == grow else 0}', source)
            for name, value in (externs or {}).items():
                kind = '.thumb_func\n' if value & 1 else ''
                text += (f'\n.global {name}\n.type {name}, '
                         f'{"%function" if value & 1 else "%object"}\n{kind}{name} = {value:#x}\n')
            (tmp / 'a.s').write_text('.syntax unified\n' + text)
            run(GCC, '-mcpu=mpcore', '-c', tmp / 'a.s', '-o', tmp / 'a.o')
            (tmp / 'a.ld').write_text(SCRIPT.format(base=base, bss=bss or base + BSS_AT))
            ld('-T', tmp / 'a.ld', tmp / 'a.o', '-o', tmp / 'a')
            run('arm-none-eabi-objcopy', '-O', 'binary', tmp / 'a', tmp / 'bin')
            self.data = (tmp / 'bin').read_bytes()
            self.base = base
            self.at = {name: int(value, 16) & (~1 if kind == 'FUNC' else ~0)
                       for value, kind, name in re.findall(
                           r'^\s*\d+: (\w+)\s+\d+ (\w+)\s+\w+\s+\w+\s+\w+ (\S+)$',
                           run('arm-none-eabi-readelf', '-sW', tmp / 'a'), re.MULTILINE)}
            sizes = dict(re.findall(r'\] (\.\w+)\s+\w+\s+\w+ \w+ (\w+)',
                                    run('arm-none-eabi-readelf', '-SW', tmp / 'a')))
            self.sizes = {name: int(sizes.get(name, '0'), 16) for name in SEGMENTS}

    def word(self, label: str) -> int:
        return struct.unpack_from('<I', self.data, self.at[label] - self.base)[0]


def tables(name: str, segments: list[tuple[int, int, int]], text: bytes = b'', data: bytes = b'',
           internal=(), exports=(), indexed=(), imports=()) -> bytes:
    """A CRO, or `static.crs`, with relocation tables.

    Places are `(segment, offset)`. `internal` has `(place, segment, addend)`,
    `exports` `(name, place)`, `indexed` places, and `imports` `(module, what,
    [(place, addend)])`, where `what` is a name, an export index or a place.
    """
    raw = util.WritableBytes
    tabs = {}
    at = 0x180

    def put(key: str, obj, size: int):
        nonlocal at
        tabs[key] = ctrtype.OffObject(at, obj)
        at += size + -size % 4

    def seg(place):
        return ctrtype.SegmentOffset(*place)

    put('text', raw(text), len(text))
    put('module_name', util.WritableStr(name), len(name) + 1)
    modules = [m for m in dict.fromkeys(m for m, _, _ in imports) if m]
    strings = [util.WritableStr(s) for s in
               [n for n, _ in exports] + modules + [w for _, w, _ in imports if isinstance(w, str)]]
    put('import_strings', strings, sum(len(s) + 1 for s in strings))
    where, offset = {}, tabs['import_strings'].off
    for s in strings:
        where.setdefault(s, offset)
        offset += len(s) + 1

    def string(s):
        return ctrtype.OffObject(where[s], util.WritableStr(s))

    abs32 = util.RelocationType.R_ARM_ABS32
    put('internal_relocs', [ctrtype.InternalRelocationEntry(seg(p), abs32, s, bytes(2), a)
                            for p, s, a in internal], 12 * len(internal))
    # Grouped as a module's rows have to adjoin.
    order = [i for m in [None, *modules] for i in imports if i[0] == m]
    first, uses = {}, []
    for entry in order:
        first[id(entry)] = at + 12 * len(uses)
        uses += [ctrtype.ImportRelocationEntry(seg(p), abs32, int(p == entry[2][-1][0]), 0,
                                               bytes(1), a) for p, a in entry[2]]
    put('import_relocations', uses, 12 * len(uses))
    put('named_import_table', [ctrtype.NamedImportTableEntry(string(i[1]), first[id(i)])
                               for i in order if isinstance(i[1], str)],
        8 * sum(isinstance(i[1], str) for i in order))
    parts = {}
    for key, kind in (('indexed_import_table', int), ('anon_import_table', tuple)):
        rows = [i for i in order if isinstance(i[1], kind)]
        for m in modules:
            mine = [n for n, i in enumerate(rows) if i[0] == m]
            parts[key, m] = ctrtype.OffSize(at + 8 * mine[0] if mine else 0, len(mine))
        put(key, [ctrtype.IndexedImportTableEntry(i[1], first[id(i)]) if kind is int else
                  ctrtype.AnonImportTableEntry(seg(i[1]), first[id(i)]) for i in rows],
            8 * len(rows))
    put('import_module_table', [
        ctrtype.ImportModuleTableEntry(string(m), parts['indexed_import_table', m],
                                       parts['anon_import_table', m]) for m in modules],
        20 * len(modules))
    put('named_export_table', [ctrtype.NamedExportTableEntry(string(n), seg(p))
                               for n, p in exports], 8 * len(exports))
    put('indexed_export_table', [seg(p) for p in indexed], 4 * len(indexed))
    put('segment_table', [], 12 * len(segments))
    put('data', raw(data), len(data))
    tabs['segment_table'].obj = [
        ctrtype.CTRSectionInfo(tabs['data'].off if off == 'data' else off, size,
                               ctrtype.CTRSectionType(kind)) for off, size, kind in segments]
    for key in ctrtype._CRO_TABLES:  # pylint: disable=protected-access
        tabs.setdefault(key, ctrtype.OffObject(at, raw(b'')))
    zero = seg((0, 0))
    module = ctrtype.CRO(misc_info=bytes(0xC), cro_size=at, bss_size=0, misc_info_2=bytes(8),
                         nnro_control_object=zero, on_load=zero, on_exit=zero,
                         on_unresolved=zero, **tabs)
    writer = util.BinaryWriter()
    module.write(writer)
    return writer.getvalue()


def label(name: str, body: str, mode: str = '') -> str:
    """A symbol of data, or of code with a `mode`, then the space it may grow by."""
    kind = {ARM: '%function', THUMB: '%function\n.thumb_func'}.get(mode, '%object')
    return f'{mode}\n.type {name}, {kind}\n{name}:\n{body}\n{name}.end:\nGROW_{name}\n'


#: code.bin. `s_*` are the places of its references.
CODE = ('.text\n'
        + label('First', '''
            s_call: bl Leaf
            s_callthumb: bl TLeaf
            s_callcond: blne Leaf
            s_beq: beq Leaf
            s_mid: b Leaf.mid
            s_thumbmid: bl TLeaf.mid
            s_gap: bl Gap
            s_alias: bl Same2
            s_inner: b Outer.in
            s_back: bl First
            ''', ARM)
        + label('Leaf', 'add r0, r0, #1\n.type Leaf.mid, %function\nLeaf.mid: bx lr', ARM)
        + label('TLeaf', 'adds r0, #2\n.type TLeaf.mid, %function\n.thumb_func\nTLeaf.mid: bx lr',
                THUMB)
        + label('Thumb', '''
            s_tthumb: bl TLeaf
            s_tarm: bl Leaf
            s_tmid: bl TLeaf.mid
            s_tarmmid: bl Leaf.mid
            bx lr
            nop
            ''', THUMB)
        + '.arm\n.type Same2, %function\nSame2:\n' + label('Same', 'mov r0, r1\nbx lr', ARM)
        + '.arm\nnop\n.type Gap, %function\nGap: mov r0, #4\nbx lr\n'
        + label('Outer', 'mov r0, #5\nmov r0, #6', ARM)
        + label('Inner', 'mov r0, #7\n.type Outer.in, %function\nOuter.in: mov r0, #8', ARM)
        + '.section .rodata, "a"\n'
        + label('Table', '''
            p_arm: .word Leaf
            p_thumb: .word TLeaf
            p_mid: .word Leaf.mid
            p_self: .word Table + 4
            p_end: .word First.end
            p_before: .word Leaf - 8
            p_rel: .word Leaf - .
            p_relthumb: .word TLeaf - .
            p_bss: .word Counter
            p_bssmid: .word Counter + 8
            p_bssgap: .word Spare + 4
            p_module: .word 0x12345
            ''')
        + 'GapData: .word 1, 2, 3\n.data\n'
        + label('Short', 'p_gapdata: .word GapData + 4')
        + label('Clash', '.word 5')
        + '.bss\nCounter: .space 16\nSpare: .space 16\nLast: .space 8\n')

ROWS = [
    ('s_call', 'CALL', 'Leaf', ''), ('s_callthumb', 'CALL', 'TLeaf', '0'),
    ('s_callcond', 'JUMP24', 'Leaf', '0'), ('s_beq', 'JUMP24', 'Leaf', '0'),
    ('s_mid', 'JUMP24', 'Leaf', '4'), ('s_thumbmid', 'CALL', 'TLeaf', '2'),
    ('s_gap', 'CALL', 'Same', 'c'), ('s_alias', 'CALL', 'Same2', '0'),
    ('s_inner', 'JUMP24', 'Outer', 'c'), ('s_back', 'CALL', 'First', '0'),
    ('s_tthumb', 'THM_CALL', 'TLeaf', '0'), ('s_tarm', 'THM_CALL', 'Leaf', '0'),
    ('s_tmid', 'THM_CALL', 'TLeaf', '2'), ('s_tarmmid', 'THM_CALL', 'Leaf', '4'),
    ('p_arm', 'ABS32', 'Leaf', '0'), ('p_thumb', 'ABS32', 'TLeaf', '0'),
    ('p_mid', 'ABS32', 'Leaf', '4'), ('p_self', 'ABS32', 'Table', '4'),
    ('p_end', 'ABS32', 'First', '28'), ('p_before', 'ABS32', 'Leaf', '-8'),
    ('p_rel', 'REL32', 'Leaf', '0'), ('p_relthumb', 'REL32', 'TLeaf', '0'),
    ('p_bss', 'ABS32', 'Counter', '0'), ('p_bssmid', 'ABS32', 'Counter', '8'),
    ('p_bssgap', 'ABS32', 'Counter', '14'), ('p_gapdata', 'ABS32', 'Table', '34'),
]
#: Name, mode, segment, and a size where it is not up to `<name>.end`.
CODE_SYMBOLS = [
    ('First', '$a', '.text'), ('Leaf', '$a', '.text'), ('TLeaf', '$t', '.text'),
    ('Thumb', '$t', '.text'), ('Same', '$a', '.text'), ('Same2', '$a', '.text', 8),
    ('Outer', '$a', '.text', 16), ('Inner', '$a', '.text'), ('Table', '$d', '.rodata'),
    # Sized short, as Ghidra does: the word at it needs the bytes after it too.
    ('Short', '$d', '.data', 1), ('Clash', '$d', '.data'),
    ('Counter', '$d', '.bss', 16), ('Last', '$d', '.bss', 8),
]

#: A module, whose pointers its tables list. `i_*` are the places of imports.
MODULE = ('.text\n'
          + label('MLeaf', 'sub r0, r0, #1\nmov r0, r0\nbx lr', ARM)
          + label('MThumb', 'adds r0, #3\nMThumb.data: bx lr', THUMB)
          + label('MClash', 'mov r0, #1\nbx lr', ARM)
          + '.section .rodata, "a"\n'
          + label('MTable', '''
              m_arm: .word MLeaf
              m_thumb: .word MThumb
              m_even: .word MThumb.data - 2
              m_mid: .word MLeaf + 8
              m_gap: .word MGap + 4
              m_data: .word MData + 4
              m_bss: .word MBss + 4
              m_bssgap: .word MBssGap
              i_clash: .word x_clash
              i_thumb: .word x_thumb
              i_mid: .word x_table + 4
              i_index: .word x_index
              i_named: .word x_named
              i_other: .word x_other
              i_same: .word MClash
              ''')
          + 'MGap: .word 1, 2\n.data\n'
          + label('MData', 'm_indata: .word MThumb\ni_indata: .word x_other')
          + '.bss\nMBss: .space 8\nMBssGap: .space 8\n')
MODULE_SYMBOLS = [
    ('MLeaf', '$a', '.text'), ('MThumb', '$t', '.text'), ('Clash', '$a', '.text', 8, 'MClash'),
    ('MTable', '$d', '.rodata'), ('MData', '$d', '.data'), ('MBss', '$d', '.bss', 8),
]
INTERNAL = [('m_arm', 'MLeaf', 0), ('m_thumb', 'MThumb', 1), ('m_even', 'MThumb', 0),
            ('m_mid', 'MLeaf', 8), ('m_gap', 'MGap', 4), ('m_data', 'MData', 4),
            ('m_bss', 'MBss', 4), ('m_bssgap', 'MBssGap', 0), ('i_same', 'MClash', 0),
            ('m_indata', 'MThumb', 1)]


class ReferenceProject(InSituProject):
    """A code.bin with `static.crs`, and two modules that import from it and each other."""

    def setUp(self):
        super().setUp()
        self.write('config.yaml', CONFIG)
        self.code = Program(CODE, 0x100000)
        self.other = Program('.text\n' + label('OtherLeaf', 'mov r0, #9\nbx lr', ARM), 0x180)
        # The addresses imports are linked at: code.bin's own, and a range per module.
        other = 0x11000000 + self.other.at['OtherLeaf'] - 0x180
        self.externs = {'x_clash': self.code.at['Clash'], 'x_thumb': self.code.at['TLeaf'] | 1,
                        'x_table': self.code.at['Table'], 'x_index': self.code.at['Leaf'],
                        'x_named': self.code.at['Same'], 'x_other': other}
        self.module_bss = 0x180 + len(Program(MODULE, 0x180, externs=self.externs).data)
        self.module = Program(MODULE, 0x180, self.module_bss, externs=self.externs)

        self.csv('code.bin', self.code, CODE_SYMBOLS)
        self.file('code.bin', self.code.data)
        self.file('static.crs', self.static())
        self.csv('Other.cro', self.other, [('OtherLeaf', '$a', '.text')])
        self.file('Other.cro', tables('Other', [(0x180, 8, 0)], self.other.data))
        content = self.mod()
        self.file('Mod.cro', content)
        self.csv('Mod.cro', self.module, MODULE_SYMBOLS,
                 {'.data': struct.unpack_from('<I', content, 0xB8)[0]
                  - self.start(self.module, '.data'),
                  '.bss': 0x80000000 - self.module_bss})
        self.rows(ROWS)

    # --- Making the originals ---

    @staticmethod
    def start(program: Program, segment: str) -> int:
        """Where a segment starts; they follow each other."""
        before = SEGMENTS[:SEGMENTS.index(segment)]
        return program.base + sum(program.sizes[s] for s in before)

    def seg(self, program: Program, name: str, bss: int) -> tuple[int, int]:
        """A label as a segment and an offset."""
        addr = program.at[name]
        if addr >= bss:
            return 3, addr - bss
        i = max(i for i in range(3) if self.start(program, SEGMENTS[i]) <= addr)
        return i, addr - self.start(program, SEGMENTS[i])

    def static(self, **more) -> bytes:
        code, bss = self.code, self.code.base + BSS_AT
        segments = [(self.start(code, s), code.sizes[s], i) for i, s in enumerate(SEGMENTS[:3])]
        return tables('|static|', [*segments, (bss, code.sizes['.bss'], 3)], **{
            'exports': [('exported_name', self.seg(code, 'Same', bss))],
            'indexed': [self.seg(code, 'First', bss), self.seg(code, 'Leaf', bss)],
            'imports': [('Other', (0, 0), [(self.seg(code, 'p_module', bss), 0)])], **more})

    def mod(self, internal=None) -> bytes:
        module, bss = self.module, self.module_bss
        data = bytearray(module.data)

        def at(name):
            return self.seg(module, name, bss)

        entries = []
        for place, target, addend in INTERNAL if internal is None else internal:
            entries.append((at(place), at(target)[0], at(target)[1] + addend))
        for name in module.at:
            if re.match('[mi]_', name):  # the loader's to fill in
                struct.pack_into('<I', data, module.at[name] - 0x180, 0)
        code, code_bss = self.code, self.code.base + BSS_AT

        def there(name):
            return self.seg(code, name, code_bss)

        size = self.start(module, '.data') - 0x180
        rodata = module.sizes['.rodata']
        return tables('Mod', [(0x180, size - rodata, 0), (0x180 + size - rodata, rodata, 1),
                              ('data', len(data) - size, 2), (0, 16, 3)],
                      bytes(data[:size]), bytes(data[size:]), entries,
                      imports=[('|static|', there('Clash'), [(at('i_clash'), 0)]),
                               ('|static|', (0, there('TLeaf')[1] | 1), [(at('i_thumb'), 0)]),
                               ('|static|', there('Table'), [(at('i_mid'), 4)]),
                               ('|static|', 1, [(at('i_index'), 0)]),
                               (None, 'exported_name', [(at('i_named'), 0)]),
                               ('Other', (0, 0), [(at('i_other'), 0), (at('i_indata'), 0)])])

    def file(self, name: str, content: bytes):
        (self.root / 'orig').mkdir(exist_ok=True)
        (self.root / 'orig' / name).write_bytes(content)

    def csv(self, name: str, program: Program, symbols: list[tuple], shift=None):
        lines = ['Location,Name,Mode,Size,Segment']
        for sym, mode, segment, *rest in symbols:
            at = rest[1] if len(rest) > 1 else sym
            size = rest[0] if rest else program.at[f'{at}.end'] - program.at[at]
            addr = program.at[at] + (shift or {}).get(segment, 0)
            lines.append(f'{addr:08x},{sym},{mode},{size:x},"{segment}"')
        self.write(f'symbols/{name}.csv', '\n'.join(lines) + '\n')

    def rows(self, rows: list[tuple[str, str, str, str]], name: str = 'code.bin',
             program: Program | None = None):
        at = (program or self.code).at
        self.write(f'relocs/{name}.csv', 'Location,Type,Target,Addend\n' + ''.join(
            f'{at[p] if p in at else int(p, 16):08x},{t},{s},{a}\n' for p, t, s, a in rows))

    # --- Looking at the split ---

    def link_split(self, name: str, base: int, bss: int, grow: str = '') -> bytes:
        """The bytes of a binary's split linked, with one piece made larger."""
        with unittest.mock.patch('sys.stdout'):
            config = config_module.ProjectConfig.load(self.root, name)
            image = references.Binaries(config).of(name)
        folder = self.root / 'split' / name
        out = self.root / 'moved'
        out.mkdir(exist_ok=True)
        files = []
        for piece in [*image.pieces, *image.bss]:
            files.append(folder / f'{piece.name}.o')
            if piece.name == grow or {piece.name, grow} == {'Same', 'Same2'}:
                flags = '"ax"' if piece.segment == '.text' else '"aw"'
                (out / 'more.s').write_text(f'.section {piece.segment}, {flags}\n'
                                            f'.space {GROW}\n')
                run(GCC, '-c', out / 'more.s', '-o', out / 'more.o')
                ld('-r', files[-1], out / 'more.o', '-o', out / 'larger.o')
                files[-1] = out / 'larger.o'
        if (folder / '.imports.o').exists():
            files.append(folder / '.imports.o')
        ld('--no-warn-mismatch', '-T', REPO / '3dsd/linker.ld', '-z', 'max-page-size=4',
           f'-Ttext-segment={base:#x}', f'-Tbss={bss:#x}', *files, '-o', out / 'linked')
        run('arm-none-eabi-objcopy', '-O', 'binary', out / 'linked', out / 'bin')
        return (out / 'bin').read_bytes()

    def relocs(self, name: str, piece: str) -> dict[int, tuple[str, str]]:
        """`{offset: (type, symbol)}` in one split object."""
        found = re.findall(r'^(\w{8})  \w+ (\w+)\s+\w+   (\S+)$', run(
            'arm-none-eabi-readelf', '-rW', self.root / f'split/{name}/{piece}.o'), re.MULTILINE)
        return {int(at, 16): (kind, symbol) for at, kind, symbol in found}


@unittest.skipUnless(GCC and OBJDIFF, 'needs arm-none-eabi-gcc and objdiff-cli')
class Split(ReferenceProject):
    """The split's relocations, linked in place and elsewhere."""

    def expect(self, program: Program) -> bytes:
        """What the link of code.bin's split gives: the word `static.crs` has as
        well, which the loader fills in."""
        data = bytearray(program.data)
        struct.pack_into('<I', data, program.at['p_module'] - program.base, 0x10000000)
        return bytes(data)

    def test_code_moves(self):
        out = self.run_3dsd('split', '.')
        self.assertIn('27 references (1 from the CRO tables, 26 from relocs/), '
                      '0 left as plain bytes', out)
        bss = 0x100000 + BSS_AT
        self.assertEqual(self.link_split('code.bin', 0x100000, bss), self.expect(self.code))
        for piece in ('First', 'Leaf', 'TLeaf', 'Thumb', 'Same', 'Outer', 'Inner', 'Table',
                      'Clash'):
            with self.subTest(piece):
                moved = Program(CODE, 0x100000, grow=piece)
                self.assertNotEqual(moved.data, self.code.data)
                self.assertEqual(self.link_split('code.bin', 0x100000, bss, piece),
                                 self.expect(moved))
        # .bss and the whole binary elsewhere.
        moved = Program(CODE, 0x200000, bss + 0x100)
        self.assertEqual(self.link_split('code.bin', 0x200000, bss + 0x100), self.expect(moved))

    def test_module_moves(self):
        out = self.run_3dsd('split', '.')
        self.assertIn('Mod.cro: 17 references (17 from the CRO tables, 0 from relocs/), '
                      '0 left as plain bytes', out)
        for piece in ('', 'MLeaf', 'MThumb', 'Clash', 'MTable', 'MData'):
            with self.subTest(piece):
                bss = self.module_bss + 0x100
                moved = Program(MODULE, 0x180, bss, grow='MClash' if piece == 'Clash' else piece,
                                externs=self.externs)
                self.assertEqual(self.link_split('Mod.cro', 0x180, bss, piece), moved.data)

    def test_compiled_among_the_split(self):
        # What the split refers to inside a piece has to be there when compiled
        # code stands in for it: `TLeaf|t2` is one of the labels it needs.
        self.source('Leaf', function('Leaf', ARM, 'add r0, r0, #1\nbx lr'))
        self.source('TLeaf', function('TLeaf', THUMB, 'adds r0, #2\nbx lr'))
        self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()
        self.assertEqual(self.summary()['functions'], ['Leaf', 'TLeaf'])

    def test_import_names(self):
        self.run_3dsd('split', '.')
        at = self.module.at
        found = self.relocs('Mod.cro', 'MTable')
        self.assertEqual({p: found[at[p] - at['MTable']] for p in at if p.startswith('i_')
                          and p != 'i_indata'}, {
            'i_clash': ('R_ARM_ABS32', '|static|:Clash'),
            'i_thumb': ('R_ARM_ABS32', '|static|:TLeaf'),
            'i_mid': ('R_ARM_ABS32', '|static|:Table'),
            'i_index': ('R_ARM_ABS32', '|static|:Leaf'),
            'i_named': ('R_ARM_ABS32', '|static|:Same2'),
            'i_other': ('R_ARM_ABS32', 'Other:OtherLeaf'),
            'i_same': ('R_ARM_ABS32', 'Clash')})

    def test_missing_binaries(self):
        for path, reason, others in [
                ('orig/Other.cro', 'Other: the module is not in orig/', ['symbols/Other.cro.csv']),
                ('orig/static.crs', '|static|: static.crs is not in orig/', [])]:
            with self.subTest(path):
                kept = {self.root / p: (self.root / p).read_bytes() for p in (path, *others)}
                for file in kept:
                    file.unlink()
                out = self.run_3dsd('split', '.')
                self.assertEqual(out.count('have no symbol to be named after'), 1, out)
                self.assertEqual(out.count(reason), 1, out)
                self.assertRegex(out, r'Mod\.cro: 17 references .*, \d to imports without a name')
                self.run_3dsd('build', '.', '--in-situ')
                self.assert_rebuilt('Mod.cro')
                self.assert_rebuilt('code.bin')
                for file, content in kept.items():
                    file.write_bytes(content)

    def test_missing_csv(self):
        # A project has to have them all, but one binary can be looked at alone.
        (self.root / 'symbols/Other.cro.csv').unlink()
        with unittest.mock.patch('sys.stdout'):
            config = config_module.ProjectConfig.load(self.root, 'Mod.cro')
        binaries = references.Binaries(config)
        refs = references.References(binaries, 'Mod.cro')
        self.assertEqual(binaries.missing, {'Other': 'there is no symbols/Other.cro.csv'})
        self.assertEqual((len(refs.found), refs.by_address), (17, 2))
        self.assertIn('Other:0+0', refs.imports)

    def test_redone_when_an_input_changes(self):
        self.run_3dsd('split', '.')

        def redone() -> list[str]:
            return sorted(re.findall(r'^Splitting (\S+)\.\.\.$', self.run_3dsd('split', '.'),
                                     re.MULTILINE))

        self.assertEqual(redone(), [])
        self.rows(ROWS[:-1])
        self.assertEqual(redone(), ['code.bin'])
        # The name of an import, in the CSV of the binary it comes from.
        other = self.root / 'symbols/Other.cro.csv'
        other.write_text(other.read_text().replace('OtherLeaf', 'Renamed'))
        self.assertEqual(redone(), ['Mod.cro', 'Other.cro', 'code.bin'])
        self.assertEqual(self.relocs('code.bin', 'Table')[0x2C], ('R_ARM_ABS32', 'Other:Renamed'))
        self.file('static.crs', self.static(indexed=[(0, 0), (0, 0)]))
        self.assertIn('Mod.cro', redone())
        at = self.module.at
        self.assertEqual(self.relocs('Mod.cro', 'MTable')[at['i_index'] - at['MTable']][1],
                         '|static|:First')
        self.assertEqual(redone(), [])

    def test_name_of_a_gap(self):
        gap = f"{self.code.at['Same.end']:08x}"
        path = self.root / 'symbols/code.bin.csv'
        path.write_text(path.read_text().replace(',Leaf,', f',{gap[2:].zfill(8)},'))
        offset = f"{self.code.at['Same.end'] - 0x100000:08x}"
        path.write_text(path.read_text().replace(f',{gap},', f',{offset},'))
        self.rows([])
        self.assertIn(f"names a symbol '{offset}'", self.run_3dsd('split', '.', ok=False))


@unittest.skipUnless(GCC and OBJDIFF, 'needs arm-none-eabi-gcc and objdiff-cli')
class Rows(ReferenceProject):
    """What `relocs/<binary>.csv` may not say."""

    def test_bad_rows(self):
        site = f"{self.code.at['p_arm'] + 2:08x}"
        cases = [
            (('p_arm', 'ABS32', 'TLeaf', ''), 'has a wrong value: the word there is'),
            (('p_arm', 'ABS32', 'Leaf', '4'), 'has a wrong value'),
            (('p_rel', 'REL32', 'Leaf', '4'), 'has a wrong value'),
            (('s_call', 'CALL', 'Same', ''), 'has a wrong value: the branch there goes to'),
            (('s_tthumb', 'THM_CALL', 'Leaf', ''), 'has a wrong value'),
            (('s_call', 'JUMP24', 'Leaf', ''), 'has a wrong type'),
            (('s_beq', 'CALL', 'Leaf', ''), 'has a wrong type'),
            (('p_arm', 'CALL', 'Leaf', ''), 'has a wrong type'),
            (('s_call', 'THM_CALL', 'Leaf', ''), 'has a wrong type'),
            (('p_arm', 'ABS32', 'Nothing', ''), "has an unknown target: symbols/code.bin.csv"),
            (('p_arm', 'ABS16', 'Leaf', ''), "has an unknown type 'ABS16'"),
            (('p_arm', 'ABS32', 'Leaf', 'zz'), "has no valid Addend: 'zz'"),
            (('00300000', 'ABS32', 'Leaf', ''), 'is not in the bytes of code.bin'),
            (('p_module', 'ABS32', 'Leaf', ''), 'contradicts the CRO tables'),
            (('p_module', 'NONE', '', ''), 'contradicts the CRO tables'),
        ]
        for row, error in cases:
            with self.subTest(row):
                self.rows([row])
                out = self.run_3dsd('split', '.', ok=False)
                self.assertIn('1 bad row in relocs/code.bin.csv', out)
                self.assertRegex(out, rf'row 2 \(.*{row[1]}.*\) {re.escape(error)}')
        for row, error in [(('p_arm', 'ABS32', 'Leaf', '0'), 'repeats row 2'),
                           ((site, 'ABS32', 'Leaf', '0'), 'overlaps row 2')]:
            with self.subTest(row):
                self.rows([('p_arm', 'ABS32', 'Leaf', ''), row])
                self.assertIn(error, self.run_3dsd('split', '.', ok=False))
        # Every bad row is named at once.
        self.rows([case[0] for case in cases[:3]])
        self.assertIn('3 bad rows', self.run_3dsd('split', '.', ok=False).replace(
            'repeats row 2', ''))
        self.write('relocs/code.bin.csv', 'Location,Type,Target,Addend\nxyz,ABS32,Leaf,0\n')
        self.assertIn("no valid Location: 'xyz'", self.run_3dsd('split', '.', ok=False))
        self.write('relocs/code.bin.csv', 'Location,Target\n')
        self.assertIn('has no Type column', self.run_3dsd('split', '.', ok=False))

    def test_none_warns(self):
        self.rows([*ROWS[:-1], ('p_gapdata', 'NONE', '', '')])
        out = self.run_3dsd('split', '.')
        self.assertIn('WARNING', out.upper())
        self.assertRegex(out, r'row 27 \(.*NONE')
        self.assertEqual(self.relocs('code.bin', 'Short'), {})

    def test_module_rows(self):
        module = self.module
        self.rows([('m_arm', 'ABS32', 'MLeaf', ''), ('m_thumb', 'ABS32', 'MThumb', '')],
                  'Mod.cro', module)
        self.run_3dsd('split', '.')
        for row in [('m_arm', 'ABS32', 'MThumb', ''), ('i_clash', 'ABS32', 'Clash', ''),
                    ('MGap', 'ABS32', 'MLeaf', ''), ('m_arm', 'NONE', '', '')]:
            with self.subTest(row):
                self.rows([row], 'Mod.cro', module)
                self.assertIn('contradicts the CRO tables', self.run_3dsd('split', '.', ok=False))

    def test_stray_file(self):
        self.write('relocs/Gone.cro.csv', 'Location,Type,Target,Addend\n')
        self.assertIn('belong to no binary', self.run_3dsd('split', '.'))


#: Module functions with a pool each: own code, a Thumb function, an import whose
#: name the module has too, an unnamed string, and a word that is no pointer.
POOLS = {'Own': 'MLeaf', 'OwnThumb': 'MThumb', 'Imported': 'Clash', 'Text': '.LText',
         'Number': '0'}
#: At the start of its section: any other offset is in the word, for objdiff to see.
TEXT = '.section .rodata.str, "a"\n.LText: .asciz "{}"\n'


@unittest.skipUnless(GCC and OBJDIFF, 'needs arm-none-eabi-gcc and objdiff-cli')
class Pointers(ReferenceProject):
    """Compiled code whose pointers objdiff cannot compare: the file holds zero."""

    def setUp(self):
        super().setUp()
        source = ('.text\n' + label('MLeaf', 'sub r0, r0, #1\nbx lr', ARM)
                  + label('MThumb', 'adds r0, #3\nbx lr', THUMB)
                  + label('MClash', 'mov r0, #1\nbx lr', ARM)
                  + ''.join(label(n, f'ldr r0, {n}.p\nbx lr\n{n}.p: .word 0', ARM) for n in POOLS)
                  + '.section .rodata, "a"\n' + label('MTable', '.word 0, 0')
                  + '.asciz "one"\nText.s: .asciz "right"\n.balign 4\n')
        program = Program(source, 0x180)
        at, text = program.at, program.sizes['.text']
        entries = [((0, at['Own.p'] - 0x180), 0, at['MLeaf'] - 0x180),
                   ((0, at['OwnThumb.p'] - 0x180), 0, at['MThumb'] - 0x180 + 1),
                   ((0, at['Text.p'] - 0x180), 1, at['Text.s'] - 0x180 - text),
                   ((1, 0), 0, at['MLeaf'] - 0x180), ((1, 4), 0, at['MThumb'] - 0x180 + 1)]
        clash = self.seg(self.code, 'Clash', self.code.base + BSS_AT)
        self.file('Mod.cro', tables(
            'Mod', [(0x180, text, 0), (0x180 + text, program.sizes['.rodata'], 1)], program.data,
            internal=entries, imports=[('|static|', clash, [((0, at['Imported.p'] - 0x180), 0)])]))
        self.csv('Mod.cro', program, [
            ('MLeaf', '$a', '.text'), ('MThumb', '$t', '.text'),
            ('Clash', '$a', '.text', 8, 'MClash'), *((n, '$a', '.text', 8) for n in POOLS),
            *((f'{n}Pool', '$d', '.text', 4, f'{n}.p') for n in POOLS),
            ('MTable', '$d', '.rodata')])
        for name, target in POOLS.items():
            self.pool(name, target)
        self.source('MTable', self.table('MLeaf, MThumb'), 'Mod.cro')

    def pool(self, name: str, target: str, text: str = 'right'):
        code = function(name, ARM, f'ldr r0, {name}.p\nbx lr', f'{name}.p: .word {target}')
        if target == '.LText':
            code = code.replace('.LText', f'.LText.{name}') + TEXT.format(text).replace(
                '.LText', f'.LText.{name}')
        self.source(name, code, 'Mod.cro')

    @staticmethod
    def table(words: str) -> str:
        return ('.section .rodata.tab, "a"\n.global MTable\n.type MTable, %object\n'
                f'MTable: .word {words}\n.size MTable, 8\n')

    def test_right_pointers(self):
        self.run_3dsd('build', '.', '--in-situ')
        for name in ('code.bin', 'Mod.cro', 'Other.cro'):
            self.assert_rebuilt(name)
        summary = self.summary('Mod.cro')
        self.assertEqual(summary['left'], [])
        self.assertEqual(set(summary['functions']), set(POOLS))
        self.assertEqual(summary['data'], ['MTable'])

    def test_wrong_pointers(self):
        for name, target, text, message in [
                ('Own', 'MThumb', '', 'refers to MThumb, not MLeaf'),
                ('Own', 'TLeaf', '', 'refers to TLeaf, not MLeaf'),
                ('Imported', 'Table', '', 'refers to Table, not |static|:Clash'),
                ('Text', '.LText', 'wrong', 'not 000'),
                ('Imported', '.LText', 'right', 'not |static|:Clash'),
                ('Number', 'MLeaf', '', 'refers to MLeaf, not a pointer at all')]:
            with self.subTest(f'{name}: {target}'):
                self.pool(name, target, text)
                out = self.run_3dsd('build', '.', '--in-situ', ok=False)
                self.assertIn('WRONG POINTERS: Mod.cro', out)
                self.assertRegex(out, rf'{name}, at \+0x8: .*{re.escape(message)}')
                self.assertIn(f'src/Mod.cro/{name}.c', out)
                self.pool(name, POOLS[name])
        self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt('Mod.cro')

    def test_wrong_pointer_in_data(self):
        self.source('MTable', self.table('MLeaf, MLeaf'), 'Mod.cro')
        out = self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt('Mod.cro')
        self.assertIn('have a pointer other than the CRO tables do (1)', out)
        self.assertEqual([(x['name'], x['detail']) for x in self.summary('Mod.cro')['left']],
                         [('MTable', '+0x4: MLeaf, not MThumb')])
        self.assertEqual(json.loads((self.root / 'link/Mod.cro.in-situ.json').read_text())['data'],
                         [])


if __name__ == '__main__':
    unittest.main()
