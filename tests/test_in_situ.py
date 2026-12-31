"""Rebuilds small synthetic binaries in situ, end to end.

The original is one assembly program, linked at its real address; the project's
sources are the same functions, each in a file of its own. See
test_multi_version.py for the toolchain it needs.
"""

import contextlib
import importlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from test_multi_version import CONFIG, GCC, OBJDIFF, ProjectTest, cro

util = importlib.import_module('3dsd.util')

ARM, THUMB, DATA = '.arm', '.thumb', ''


def function(name: str, mode: str, body: str, after: str = '') -> str:
    """A function's assembly. `after` follows its end, like armcc's literal pools."""
    kind = '.thumb_func' if mode == THUMB else ''
    return (f'.syntax unified\n{mode}\n.balign 4\n.global {name}\n.type {name}, %function\n{kind}\n'
            f'{name}:\n{body}\n.size {name}, . - {name}\n{after}\n')


#: What both the original and the matching sources are made of.
FUNCTIONS = {
    'Leaf': function('Leaf', ARM, 'add r0, r0, #1\nbx lr'),
    'TLeaf': function('TLeaf', THUMB, 'adds r0, #2\nbx lr'),
    'ArmCalls': function('ArmCalls', ARM, 'push {r4, lr}\nbl Leaf\nbl TLeaf\npop {r4, pc}'),
    'ThumbCalls': function('ThumbCalls', THUMB, 'push {r4, lr}\nbl TLeaf\nbl Leaf\npop {r4, pc}'),
    'ArmTail': function('ArmTail', ARM, 'add r0, r0, #3\nb Leaf'),
    # Reads a .bss counter through a pool in its middle.
    'MidPool': function('MidPool', ARM, 'ldr r0, MidPool.d\nb MidPool.a\nMidPool.d: .word Counter\n'
                                        'MidPool.a: ldr r0, [r0, #4]\nbx lr'),
    # A named table, an unnamed string and .bss through a pool after its end.
    'TrailPool': function('TrailPool', ARM,
                          'ldr r0, TrailPool.p\nldr r1, TrailPool.p + 4\n'
                          'ldr r2, TrailPool.p + 8\nbx lr',
                          'TrailPool.p: .word Table, .LText, Counter + 8'),
    'ThumbPool': function('ThumbPool', THUMB, 'ldr r0, ThumbPool.p\nldr r1, ThumbPool.p + 4\nbx lr',
                          'nop\nThumbPool.p: .word Table + 4, Counter + 4'),
    # One address, three names; the split keeps only one of them.
    'Copy': function('Copy', ARM, 'mov r0, r1\nbx lr'),
    'Aliases': function('Aliases', ARM, 'push {r4, lr}\nbl Copy\nbl Copy2\nbl ns_Copy\n'
                                        'pop {r4, pc}'),
    'Thunk': function('Thunk', ARM, 'mov r1, #1\nb TLeaf'),
    'Differs': function('Differs', ARM, 'mov r0, #9\nbl Leaf\nmov r0, #5\nbx lr'),
    'Last': function('Last', ARM, 'mov r0, #7\nbx lr'),
}
#: An unnamed string, not first in its section. Only one source may use it: GCC marks
#: each literal section `$d`, and a pool that refers past a later mark misses 100%.
STRING = '.section .rodata.str, "a"\n.asciz "one"\n.LText: .asciz "a literal.."\n'
TABLE = ('.section .rodata.tab, "a"\n.global Table\n.type Table, %object\n'
         'Table: .word Leaf, TLeaf, Counter\n.size Table, 12\n')
#: The original reaches TLeaf from ARM code's `b` through a veneer.
VENEER = '.arm\n.balign 4\nVeneer: ldr pc, [pc, #-4]\n.word TLeaf\n'

#: Calls through the stubs armlink makes, by their plain names.
CALLERS = {
    'CallsImport': function('CallsImport', ARM, 'push {r4, lr}\nbl _Z6b_funci\npop {r4, pc}'),
    'ThumbImport': function('ThumbImport', THUMB,
                            'push {r4, lr}\nbl _Z6b_funci\npop {r4, pc}'),
    'TailImport': function('TailImport', ARM, 'mov r0, #1\nb _Z6b_funci'),
    # A veneer to a function here, to an alias the CSV lacks, and to an import.
    'CallsVeneer': function('CallsVeneer', ARM, 'push {r4, lr}\nbl Near\nbl Alias\nbl Far\n'
                                                'pop {r4, pc}'),
    # A veneer of a shape that is not followed.
    'TailOther': function('TailOther', ARM, 'mov r0, #2\nb Near'),
    'Near': function('Near', ARM, 'mov r0, #3\nbx lr'),
}
STUBS = {'_Z6b_funci@|static|': 'Import', '$Ven$AA$L$$Near': 'VenNear',
         '$Ven$AA$L$$Alias': 'VenAlias', '$Ven$AA$L$$Far@|static|': 'VenFar',
         '$Ven$AA$I$$Near': 'VenOther'}

BSS = '.bss\n.global Counter\nCounter: .space 16\n'
SCRIPT = ('SECTIONS {{ . = {base:#x}; .text : {{ *(.text) }} '
          '.rodata : {{ *(.rodata.tab) *(.rodata.str) }} .bss : {{ BssStart = .; *(.bss) }} }}')


def link(source: str, base: int) -> tuple[bytes, dict[str, tuple[int, int]]]:
    """`(bytes, {symbol: (address, size)})` of an assembly program linked at `base`."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / 'a.s').write_text(source)
        (tmp / 'a.ld').write_text(SCRIPT.format(base=base))
        subprocess.run([GCC, '-mcpu=mpcore', '-c', 'a.s', '-o', 'a.o'], cwd=tmp, check=True)
        subprocess.run(['arm-none-eabi-ld', '-T', 'a.ld', '--use-blx', '--entry=0', 'a.o',
                        '-o', 'a'], cwd=tmp, check=True, capture_output=True)
        subprocess.run(['arm-none-eabi-objcopy', '-O', 'binary', 'a', 'a.bin'], cwd=tmp,
                       check=True)
        listing = subprocess.run(['arm-none-eabi-readelf', '-sW', 'a'], cwd=tmp, check=True,
                                 capture_output=True, text=True).stdout
        found = {}
        for value, size, kind, name in re.findall(
                r'^\s*\d+: (\w+)\s+(\d+) (\w+)\s+\w+\s+\w+\s+\w+ (\S+)$', listing, re.MULTILINE):
            found[name] = (int(value, 16) & (~1 if kind == 'FUNC' else ~0), int(size))
        return (tmp / 'a.bin').read_bytes(), found


class InSituProject(ProjectTest):
    """Helpers to give a project originals and assembly sources."""

    def original(self, name: str, content: bytes, csv: list[tuple[int, str, str, int, str]]):
        (self.root / 'orig').mkdir(exist_ok=True)
        (self.root / 'orig' / name).write_bytes(content)
        self.write(f'symbols/{name}.csv', 'Location,Name,Mode,Size,Segment\n' + ''.join(
            f'{a:08x},{n},{m},{s:08x},"{g}"\n' for a, n, m, s, g in csv))

    def source(self, name: str, text: str, folder: str = 'code.bin'):
        """A source file holding assembly, in sections of its own."""
        text = f'.section .text.{name}, "ax"\n{text}'
        if '.LText' in text:
            text += STRING
        lines = ''.join(json.dumps(line + '\n') + '\n' for line in text.splitlines())
        self.write(f'src/{folder}/{name}.c', f'asm({lines});\n')

    def summary(self, name: str = 'code.bin') -> dict:
        return json.loads((self.root / f'link/{name}.in-situ.json').read_text())

    def assert_rebuilt(self, name: str = 'code.bin'):
        self.assertEqual((self.root / 'out' / name).read_bytes(),
                         (self.root / 'orig' / name).read_bytes())


@unittest.skipUnless(GCC and OBJDIFF, 'needs arm-none-eabi-gcc and objdiff-cli')
class InSitu(InSituProject):
    """One project, whose sources each test chooses."""

    def setUp(self):
        super().setUp()
        self.write('config.yaml', CONFIG)
        original = {**FUNCTIONS, 'Thunk': FUNCTIONS['Thunk'].replace('b TLeaf', 'b Veneer')}
        original['Copy'] = '.arm\n.global Copy2, ns_Copy\nCopy2:\nns_Copy:\n' + original['Copy']
        code, at = link('.text\n' + ''.join(original.values()) + VENEER + TABLE + STRING + BSS,
                        0x100000)
        # Of the names at one address, the split and the report keep the last.
        rows = [('Copy2', '$a', '.text'), ('ns_Copy', '$a', '.text'), ('Veneer', '$a', '.text')]
        rows += [(name, '$t' if THUMB + '\n' in text else '$a', '.text')
                 for name, text in FUNCTIONS.items()]
        rows += [('Table', '$d', '.rodata'), ('BssStart', '$d', '.bss'),
                 ('Counter', '$d', '.bss')]
        sizes = {'Copy2': at['Copy'][1], 'ns_Copy': at['Copy'][1], 'Veneer': 8, 'Counter': 16}
        # A name the split has to change to make a file of.
        csv = [(at[n][0], 'ns::Copy' if n == 'ns_Copy' else n, mode, sizes.get(n, at[n][1]), seg)
               for n, mode, seg in rows]
        csv += [(at['MidPool.d'][0], '$d', '$d', 4, '.text'),
                (at['MidPool.a'][0], '$a', '$a', 8, '.text'),
                (at['TrailPool.p'][0], 'PoolOne', '$d', 4, '.text'),
                (at['TrailPool.p'][0] + 4, 'PoolTwo', '$d', 8, '.text'),
                (at['ThumbPool.p'][0], 'PoolThree', '$d', 8, '.text')]
        self.at = at
        # Page padding follows .data in the file, past where .bss begins.
        self.original('code.bin', code + bytes(64), csv)

    def sources(self):
        """Matching sources for everything, and the table."""
        for name, text in FUNCTIONS.items():
            self.source(name, text.replace('ns_Copy', 'Copy'))
        self.source('Table', TABLE)

    @contextlib.contextmanager
    def only_objdiff_in_tools(self):
        """Hides any objdiff-cli on PATH, which would be used before the one in tools/."""
        path = ':'.join(p for p in os.environ['PATH'].split(':')
                        if not (Path(p) / 'objdiff-cli').exists())
        with unittest.mock.patch.dict('os.environ', {'PATH': path}):
            yield

    @contextlib.contextmanager
    def lenient_objdiff(self):
        """An objdiff that scores a function without comparing what it refers to."""
        cli = self.root / 'tools/objdiff-cli'
        cli.unlink()
        cli.write_text(f'#!/bin/sh\nexec "{Path(OBJDIFF).resolve()}" "$@" '
                       '-c functionRelocDiffs=none\n')
        cli.chmod(0o755)
        with self.only_objdiff_in_tools():
            yield

    def test_everything_from_source(self):
        self.sources()
        out = self.run_3dsd('build', '.', '--in-situ')
        self.assertIn('MATCH: code.bin', out)
        self.assert_rebuilt()
        summary = self.summary()
        self.assertEqual(summary['left'], [])
        self.assertEqual(set(summary['functions']), set(FUNCTIONS))
        self.assertEqual(summary['data'], ['Table'])
        self.assertIn(f'code.bin: {len(FUNCTIONS)} functions and 1 data object from source', out)

        # The linker placed the compiled objects, not the split's, where the
        # originals were: the map says so, and the split's can be gone.
        linked = (self.root / 'link/code.bin_linked.map').read_text()
        for name in FUNCTIONS:
            place = self.at[name][0]
            self.assertRegex(linked, rf'0x0*{place:x}\s+0x\w+ '
                                     rf'\S*link/code\.bin\.in-situ/{place - 0x100000:08x}\.o')
            self.assertNotIn(f'split/code.bin/{name}.o', linked)
            (self.root / f'split/code.bin/{name}.o').unlink()
        shutil.rmtree(self.root / 'link')
        shutil.rmtree(self.root / 'out')
        self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()

    def test_no_sources(self):
        out = self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()
        self.assertIn('original bytes only', out)
        self.assertEqual(self.summary()['pieces'], [])
        linked = (self.root / 'link/code.bin_linked.map').read_text()
        self.assertNotIn('.in-situ/', linked)

    def test_non_matching_falls_back(self):
        self.sources()
        self.source('Differs', FUNCTIONS['Differs'].replace('#5', '#6'))
        self.source('Leaf', FUNCTIONS['Leaf'].replace('bx lr', 'mov r3, r3\nbx lr'))
        self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()
        self.assertEqual(set(FUNCTIONS) - set(self.summary()['functions']), {'Differs', 'Leaf'})

    def test_pool_not_matching(self):
        self.sources()
        self.source('ThumbPool', FUNCTIONS['ThumbPool'].replace('Table + 4', '0x1234'))
        out = self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()
        self.assertEqual(self.matches('.')['ThumbPool'], 100.0)
        self.assertNotIn('ThumbPool', self.summary()['functions'])
        self.assertRegex(out, r'have a literal pool that is not at 100% \(1\):\s+ThumbPool')

    def test_wrong_callee_falls_back(self):
        self.sources()
        self.source('ArmCalls', FUNCTIONS['ArmCalls'].replace('bl Leaf', 'bl Copy'))
        self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()
        self.assertLess(self.matches('.')['ArmCalls'], 100.0)
        self.assertEqual(set(FUNCTIONS) - set(self.summary()['functions']), {'ArmCalls'})

    def test_scored_but_different(self):
        self.sources()
        self.source('ArmCalls', FUNCTIONS['ArmCalls'].replace('bl Leaf', 'bl Copy'))
        with self.lenient_objdiff():
            out = self.run_3dsd('build', '.', '--in-situ', ok=False)
            self.assertEqual(self.matches('.')['ArmCalls'], 100.0)
            self.assertIn('MISMATCH: code.bin', out)
            self.assertRegex(out, rf"1 differ that objdiff scores at 100%:\s+"
                                  rf"{self.at['ArmCalls'][0]:08x} ArmCalls, first at \+0x4 "
                                  rf"\(a reference to Copy\), from source: "
                                  rf"src/code\.bin/ArmCalls\.c")
            self.assertNotIn('among the original bytes', out)
            # It keeps failing until the source is right.
            self.run_3dsd('build', '.', '--in-situ', ok=False)
            self.source('ArmCalls', FUNCTIONS['ArmCalls'])
            self.run_3dsd('build', '.', '--in-situ')
            self.assert_rebuilt()

    def test_mismatch_in_original_bytes(self):
        self.run_3dsd('build', '.', '--in-situ')
        built = bytearray((self.root / 'orig/code.bin').read_bytes())
        built[self.at['Last'][0] - 0x100000] ^= 1
        (self.root / 'built').write_bytes(built)
        out = self.run_3dsd('check-file', '--original', 'orig/code.bin', '--built', 'built',
                            '--binary', 'code.bin', '--stamp', 'stamp', ok=False)
        self.assertRegex(out, r'1 differ among the original bytes:\s+\w+ Last, first at \+0x0, '
                              r'from original bytes')

    def test_unresolved_references(self):
        self.sources()
        self.source('ArmTail', FUNCTIONS['ArmTail'].replace('b Leaf', 'b Elsewhere'))
        text = FUNCTIONS['TrailPool'].replace('.LText', '.LOther')
        self.source('TrailPool', text + STRING.replace('.LText', '.LOther').replace(
            'a literal', 'b literal'))
        csv = self.root / 'symbols/code.bin.csv'
        csv.write_text(re.sub(r'.*,Veneer,.*\n', '', csv.read_text()))
        with self.lenient_objdiff():
            out = self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()
        left = {item['name']: item for item in self.summary()['left']}
        self.assertEqual(left['ArmTail']['detail'], 'Elsewhere')
        self.assertIn('ArmTail (Elsewhere)', out)
        self.assertNotIn('TrailPool', self.summary()['functions'])
        # The veneer is followed by its code, whether or not it has a name.
        self.assertIn('Thunk', self.summary()['functions'])

    def test_both_flag_names(self):
        self.sources()
        graphs = []
        for flag in ('--in-situ', '--roundtrip'):
            self.run_3dsd('build', '.', flag)
            self.assert_rebuilt()
            graphs.append((self.root / 'build.ninja').read_text())
            (self.root / 'build.ninja').unlink()
            self.run_3dsd('ninja', '.', flag)
            graphs.append((self.root / 'build.ninja').read_text())
            shutil.rmtree(self.root / 'out')
            out = self.run_3dsd('build', 'src/code.bin/Leaf.c', flag, ok=False)
            self.assertIn('--in-situ applies to a full build', out)
        self.assertEqual(len(set(graphs)), 1)
        self.assertIn('in-situ=1', graphs[0])
        self.assertNotIn('roundtrip', graphs[0])
        self.assertNotIn('split/code.bin/Leaf.o', graphs[0])

    def test_nothing_changed_and_changed_score(self):
        self.sources()
        self.run_3dsd('build', '.', '--in-situ')

        def times() -> dict[str, int]:
            return {str(p.relative_to(self.root)): p.stat().st_mtime_ns
                    for d in ('build', 'out', 'link') for p in (self.root / d).rglob('*')
                    if p.is_file()}

        before = times()
        self.assertNotRegex(self.run_3dsd('build', '.', '--in-situ'), r'(?m)^\[\d+/\d+\]')
        self.assertEqual(before, times())
        self.source('Last', FUNCTIONS['Last'].replace('#7', '#8'))
        self.run_3dsd('build', '.', '--in-situ')
        self.assertNotIn('Last', self.summary()['functions'])
        self.assert_rebuilt()

    def test_without_objdiff(self):
        self.sources()
        (self.root / 'tools/objdiff-cli').unlink()
        with self.only_objdiff_in_tools():
            out = self.run_3dsd('build', '.', '--in-situ')
            self.assertIn('there are no objdiff scores', out)
            self.assert_rebuilt()
            self.assertEqual(self.summary()['functions'], [])
            linked = (self.root / 'link/code.bin_linked').stat().st_mtime_ns
            self.run_3dsd('build', '.', '--in-situ')
            self.assertEqual(linked, (self.root / 'link/code.bin_linked').stat().st_mtime_ns)

    def test_module(self):
        # A module's pointers are the loader's to fill in, zero in the file, and
        # it calls other modules through stubs whose address is one of them.
        functions = {
            'ModLeaf': function('ModLeaf', ARM, 'sub r0, r0, #1\nbx lr'),
            'ModThumb': function('ModThumb', THUMB, 'push {r4, lr}\nbl ModLeaf\npop {r4, pc}'),
            'ModCalls': function('ModCalls', ARM, 'push {r4, lr}\nbl ModThumb\nbl ModLeaf\n'
                                                  'pop {r4, pc}'),
            'ModPool': function('ModPool', ARM, 'ldr r0, ModPool.p\nbx lr',
                                'ModPool.p: .word ModLeaf'),
        }
        text = ''.join(functions.values()).replace('.word ModLeaf', '.word 0')
        stub = '.arm\nExt: ldr pc, [pc, #-4]\n.word 0\n'
        code, at = link('.text\n' + text + stub, 0x180)
        self.original('Mod.cro', cro(code), [
            *((at[n][0], n, '$t' if n == 'ModThumb' else '$a', at[n][1], '.text')
              for n in functions),
            (at['ModPool.p'][0], 'ModPoolData', '$d', 4, '.text'),
            (at['Ext'][0], 'Ext', '$a', 8, '.text')])
        for name, source in functions.items():
            self.source(name, source, 'Mod.cro')
        self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt('Mod.cro')
        self.assertEqual(set(self.summary('Mod.cro')['functions']), set(functions))

    def stubs(self, name: str, base: int, callers: dict[str, str]):
        """An original whose `callers` go through stubs, and their plain sources."""
        module = name.endswith('.cro')
        text = ''.join(callers.values())
        for plain, stub in (('bl _Z6b_funci', 'bl Import'), ('b _Z6b_funci', 'b Import'),
                            ('.word _Z6b_funci', '.word Import'), ('bl Near', 'bl VenNear'),
                            ('bl Alias', 'bl VenAlias'), ('bl Far', 'bl VenFar'),
                            ('b Near', 'b VenOther')):
            text = text.replace(plain, stub)
        near = '0' if module else 'Near'
        text += '.arm\n.balign 4\n' + ''.join(
            f'.type {label}, %function\n{label}: ldr pc, [pc, #-4]\n.word {word}\n'
            for label, word in (
                ('Import', '0'), ('VenNear', near), ('VenAlias', near), ('VenFar', '0')))
        text += 'VenOther: nop\nb Near\n'
        code, at = link('.text\n' + text, base)
        rows = [(at[n][0], n, '$t' if THUMB + '\n' in body else '$a', at[n][1], '.text')
                for n, body in callers.items()]
        rows += [(at[label][0], stub, '$a', 8, '.text') for stub, label in STUBS.items()]
        if 'ImportPtr' in callers:
            rows.append((at['ImportPtr.p'][0], 'PtrPool', '$d', 4, '.text'))
        self.original(name, cro(code) if module else code, rows)
        for caller, source in callers.items():
            self.source(caller, source, name)

    def test_linker_stubs(self):
        callers = {**CALLERS, 'ImportPtr': function(
            'ImportPtr', ARM, 'ldr r0, ImportPtr.p\nbx lr', 'ImportPtr.p: .word _Z6b_funci')}
        self.stubs('code.bin', 0x100000, callers)
        self.stubs('Mod.cro', 0x180, CALLERS)
        self.run_3dsd('build', '.', '--in-situ')
        for name, functions in (('code.bin', callers), ('Mod.cro', CALLERS)):
            with self.subTest(name):
                self.assert_rebuilt(name)
                summary = self.summary(name)
                self.assertEqual(summary['left'], [])
                self.assertEqual(set(summary['functions']), set(functions))
                relocs = subprocess.run(
                    ['arm-none-eabi-readelf', '-rW', self.root / 'out/objdiff_target' / name],
                    check=True, capture_output=True, text=True).stdout
                self.assertIn('_Z6b_funci', relocs)
                self.assertNotRegex(relocs, r'@|\$Ven')

    def test_wrong_import_is_no_match(self):
        self.stubs('code.bin', 0x100000, CALLERS)
        self.source('CallsImport', CALLERS['CallsImport'].replace('_Z6b_funci', '_Z6c_funci'))
        self.run_3dsd('build', '.', '--in-situ')
        self.assert_rebuilt()
        self.assertEqual(set(CALLERS) - set(self.summary()['functions']), {'CallsImport'})


class StubNames(unittest.TestCase):
    """The names armlink gives what it makes."""

    def test_called_name(self):
        for name, called in {
            '_Z6b_funci@|static|': '_Z6b_funci', 'FUN_00000180@Mod': 'FUN_00000180',
            '$Ven$AA$L$$_Z6b_funci': '_Z6b_funci', '$Ven$TA$I$$f': 'f',
            '$Ven$AA$L$$f@|static|': 'f', '_Z6b_funci': '_Z6b_funci', '$a': '$a',
            '$Ven$AA$L$$': '$Ven$AA$L$$', '@x': '@x', 'x@': 'x@', '$Sub$$f': '$Sub$$f',
        }.items():
            self.assertEqual(util.called_name(name), called)


class SplitSymbols(unittest.TestCase):
    """How a binary is cut up."""

    def test_covers_the_file(self):
        syms = [util.Symbol(4, 'a', '$a', 4, '.text'), util.Symbol(4, 'b', '$a', 8, '.text'),
                util.Symbol(10, 'c', '$d', 2, '.data'), util.Symbol(14, 'zi', '$d', 0, '.bss'),
                util.Symbol(40, 'far', '$d', 4, '.bss')]
        cut = [(s.addr, s.size, s.name, s.segment) for s in util.split_symbols(syms, 20)]
        self.assertEqual(cut, [
            (0, 4, '00000000', '.text'), (4, 6, 'b', '.text'), (10, 2, 'c', '.data'),
            (12, 2, '0000000c', '.data'), (14, 0, 'zi', '.bss'), (14, 6, '0000000e', '.data'),
            (40, 0, 'far', '.bss')])

    def test_refused_names_are_shortened(self):
        split = importlib.import_module('3dsd.split')
        syms = [util.Symbol(0, 'Fine', '$a', 4, '.text'),
                util.Symbol(4, 'n' * 300 + 'a', '$a', 4, '.text'),
                util.Symbol(8, 'n' * 300 + 'b', '$a', 4, '.text')]
        binary = unittest.mock.Mock(data=b'AAAABBBBCCCC')
        with tempfile.TemporaryDirectory() as tmp:
            made = [p for _, p in split.split_binary(binary, Path(tmp), syms, progress=False)]
            self.assertEqual([p.name for p in made], [
                'Fine.o', 'n' * 40 + '~00000004.o', 'n' * 40 + '~00000008.o'])
            self.assertEqual([split.object_path(Path(tmp), s) for s in syms], made)
            for path, sym in zip(made, syms):
                self.assertIn(sym.name.encode() + b'\0', path.read_bytes())

    def test_nothing_can_be_written(self):
        split = importlib.import_module('3dsd.split')
        binary = unittest.mock.Mock(data=b'AAAA')
        with (unittest.mock.patch.object(Path, 'write_bytes', side_effect=OSError(28, 'No space')),
              self.assertRaisesRegex(util.PipelineError, 'split object of Fn: No space')):
            split.split_binary(binary, Path('x'), [util.Symbol(0, 'Fn', '$a', 4, '.text')], False)


if __name__ == '__main__':
    unittest.main()
