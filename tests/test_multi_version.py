"""Builds small synthetic games, in one and several versions, end to end.

The originals are compiled with GCC, which also stands in for armcc behind a
wrapper that takes armcc's flags, so matching source really matches. Needs
arm-none-eabi-gcc and objdiff-cli (on PATH, or named by OBJDIFF_CLI); without
them the tests are skipped.

    python -m unittest discover tests
"""

import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
ctrtype = importlib.import_module('3dsd.ctrtype')
util = importlib.import_module('3dsd.util')

GCC = shutil.which('arm-none-eabi-gcc')
OBJDIFF = os.environ.get('OBJDIFF_CLI') or shutil.which('objdiff-cli')
CFLAGS = ['-mcpu=mpcore', '-marm', '-O1', '-ffreestanding', '-ffunction-sections', '-fno-ipa-icf']

ARMCC = f'''#!{sys.executable}
import subprocess, sys
from pathlib import Path
args = sys.argv[1:]
if args == ['--vsn']:
    print('ARM C/C++ Compiler, 4.1 [Build 1049]')
    sys.exit()
dep = next((a[9:] for a in args if a.startswith('--depend=')), None)
args = [a for a in args if not a.startswith('--')]
out = args[args.index('-o') + 1]
extra = ['-MD', '-MF', dep + '.gcc'] if dep else []
code = subprocess.run([{GCC!r}, *{CFLAGS!r}, *args, *extra]).returncode
if dep and code == 0:
    made = Path(dep + '.gcc')
    deps = made.read_text().replace('\\\\\\n', ' ').split(': ', 1)[1].split()
    made.unlink()
    Path(dep).write_text(''.join(f'{{out}}: {{d}}\\n' for d in deps))
if code == 0:  # GCC cannot emit an '@' in a name
    names = subprocess.run(['arm-none-eabi-nm', out], capture_output=True, text=True).stdout
    for name in (n for n in names.split() if '_AT_' in n):
        subprocess.run(['arm-none-eabi-objcopy',
                        f'--redefine-sym={{name}}={{name.replace("_AT_", "@")}}', out])
sys.exit(code)
'''


def original(functions: list[tuple[str, str]], base: int) -> tuple[bytes, str]:
    """`(code, symbol CSV)` for `(name in the CSV, C source)` functions, in order."""
    rows = ['Location,Name,Mode,Size,Segment']
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        objs = []
        for i, (_, source) in enumerate(functions):
            (tmp / f'{i}.c').write_text(source)
            objs.append(str(tmp / f'{i}.o'))
            subprocess.run([GCC, *CFLAGS, '-c', str(tmp / f'{i}.c'), '-o', objs[-1]], check=True)
        elf = tmp / 'elf'
        subprocess.run(['arm-none-eabi-ld', f'-Ttext={base:#x}', '--entry=0',
                        '--unresolved-symbols=ignore-all', '-o', str(elf), *objs],
                       check=True, capture_output=True)
        subprocess.run(['arm-none-eabi-objcopy', '-O', 'binary', '-j', '.text',
                        str(elf), str(tmp / 'bin')], check=True)
        listing = subprocess.run(['arm-none-eabi-nm', '-n', '-S', str(elf)], check=True,
                                 capture_output=True, text=True).stdout
        found = re.findall(r'^(\w+) (\w+) T (\w+)$', listing, re.MULTILINE)
        assert len(found) == len(functions), listing
        for (addr, size, _), (name, _) in zip(found, functions, strict=True):
            rows.append(f'{addr},{name},$a,{size},".text"')
        return (tmp / 'bin').read_bytes(), '\n'.join(rows) + '\n'


def cro(code: bytes) -> bytes:
    """A minimal CRO module holding `code` at 0x180."""
    seg = ctrtype.SegmentOffset.from_reader(util.BinaryReader('zero', bytes(16)))
    end = 0x180 + len(code) + 4
    raw = util.WritableBytes
    names = list(ctrtype._CRO_TABLES)  # pylint: disable=protected-access
    tables = {n: ctrtype.OffObject(end, raw(b'')) for n in names}
    tables['text'] = ctrtype.OffObject(0x180, raw(code))
    tables['module_name'] = ctrtype.OffObject(end - 4, util.WritableStr('Mod'))
    module = ctrtype.CRO(misc_info=bytes(0xC), cro_size=end, bss_size=0, misc_info_2=bytes(8),
                         nnro_control_object=seg, on_load=seg, on_exit=seg, on_unresolved=seg,
                         **tables)
    writer = util.BinaryWriter()
    module.write(writer)
    return writer.getvalue()


def func(name: str, k: int) -> str:
    """A function whose code depends on `k`."""
    return f'int {name}(int *p, int n) {{ return p[n + {k}] * {k + 3} + (n ^ {k}); }}\n'


CONFIG = '''
compilers:
  armcc_4.1_1049: deps/armcc
default:
  cc: armcc_4.1_1049
  flags: [--cpu=MPCore, -O1]
'''


@unittest.skipUnless(GCC and OBJDIFF, 'needs arm-none-eabi-gcc and objdiff-cli')
class ProjectTest(unittest.TestCase):
    """A scratch project folder, and helpers to fill and build it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / 'game'
        self.toolchain(self.root)

    def toolchain(self, root: Path):
        self.write('deps/armcc/bin/armcc', ARMCC, root)
        (root / 'deps/armcc/bin/armcc').chmod(0o755)
        (root / 'tools').mkdir(parents=True)
        for tool in ('ld', 'objcopy'):
            (root / 'tools' / tool).symlink_to(shutil.which(f'arm-none-eabi-{tool}'))
        (root / 'tools/objdiff-cli').symlink_to(Path(OBJDIFF).resolve())

    def write(self, path: str, text: str, root: Path | None = None):
        file = (root or self.root) / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(textwrap.dedent(text))

    def binary(self, folder: str, functions: list[tuple[str, str]], name: str = 'code.bin'):
        """Put an original and its CSV in a project or version folder."""
        module = name.endswith('.cro')
        code, csv = original(functions, 0x180 if module else 0x100000)
        orig = self.root / folder / 'orig' / name
        orig.parent.mkdir(parents=True, exist_ok=True)
        orig.write_bytes(cro(code) if module else code)
        self.write(f'{folder}/symbols/{name}.csv', csv)

    def run_3dsd(self, *args: str, cwd: Path | None = None, ok: bool = True) -> str:
        result = subprocess.run([sys.executable, '-m', '3dsd', *args], cwd=cwd or self.root,
                                env={**os.environ, 'PYTHONPATH': str(REPO), 'NO_COLOR': '1'},
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                check=False)
        self.assertEqual(result.returncode == 0, ok, result.stdout)
        self.assertNotIn('Traceback', result.stdout)
        return result.stdout

    def matches(self, folder: str, unit: str = 'code.bin') -> dict[str, float]:
        """`{function: match percent}` from a saved report."""
        report = json.loads((self.root / folder / 'out/report.json').read_text())
        return {f['name']: f.get('fuzzy_match_percent', 0.0)
                for u in report['units'] if u['name'] == unit for f in u.get('functions', [])}

    def times(self, folder: str) -> dict[str, int]:
        return {str(p): p.stat().st_mtime_ns for d in ('build', 'out')
                for p in (self.root / folder / d).rglob('*') if p.is_file()}


class TwoVersions(ProjectTest):
    """The scenarios of docs/multi-version-requirements.md, "Done when"."""

    def setUp(self):
        super().setUp()
        self.write('config.yaml', CONFIG)
        gen = 'FUN_00100000'
        self.binary('versions/A', [
            (gen, func('a0', 40)), ('Shared', func('s', 1)), ('Cond', func('c', 2)),
            ('Replaced', func('r', 4)), ('OnlyA', func('o', 6))])
        self.binary('versions/B', [
            (gen, func('b0', 50)), ('Extra', func('e', 9)), ('Shared', func('s', 1)),
            ('Cond', func('c', 3)), ('Replaced', func('r', 5))])
        self.write('versions/A/config.yaml', 'defines: [VERSION=1]\n')
        self.write('versions/B/config.yaml', 'defines: [VERSION=2]\n')
        self.write('include/k.h', '#define K 1\n')
        self.write('src/code.bin/Shared.c', '#include "k.h"\n' + func('Shared', 1).replace(
            'n + 1', 'n + K'))
        self.write('src/code.bin/Cond.c', '#if VERSION >= 2\n' + func('Cond', 3)
                   + '#else\n' + func('Cond', 2) + '#endif\n')
        self.write('src/code.bin/sub/Replaced.c', func('Replaced', 4))
        self.write('src/code.bin/OnlyA.c', func('OnlyA', 6))
        self.write('versions/B/src/code.bin/sub/Replaced.c', func('Replaced', 5))
        self.write('versions/A/src/code.bin/FUN_00100000.c', func(gen, 40))
        self.write('versions/B/src/code.bin/FUN_00100000.c', func(gen, 50))

    def test_everything_matches(self):
        out = self.run_3dsd('build', '.')
        self.assertEqual(set(self.matches('versions/A').values()), {100.0})
        b = self.matches('versions/B')
        self.assertEqual({n for n, p in b.items() if p == 100.0},
                         {'FUN_00100000', 'Shared', 'Cond', 'Replaced'})
        self.assertNotIn('defines no symbols', out)
        self.assertNotIn('auto-generated', out)
        self.assertIn('shared: 2 of 3 symbols are in symbols/code.bin.csv', out)
        summary = out[out.index('=== Versions ==='):]
        self.assertRegex(summary, r'(?m)^  A  .*100\.0000%')
        self.assertRegex(summary, r'(?m)^  B  ')

    def test_generated_name_in_shared_source(self):
        shutil.rmtree(self.root / 'versions/B/src/code.bin')
        (self.root / 'versions/A/src/code.bin/FUN_00100000.c').rename(
            self.root / 'src/code.bin/FUN_00100000.c')
        out = self.run_3dsd('build', '.')
        self.assertIn('FUN_00100000 (src/code.bin/FUN_00100000.c): A, B', out)
        # It is still paired, and one version alone gives no such warning.
        self.assertEqual(self.matches('versions/A')['FUN_00100000'], 100.0)
        self.assertNotIn('auto-generated', self.run_3dsd('build', 'versions/A'))
        # A version without originals still has its say.
        shutil.rmtree(self.root / 'versions/B/orig')
        self.assertIn('FUN_00100000.c): A, B', self.run_3dsd('build', '.'))

    def test_generated_name_of_a_stub(self):
        # The stub's own address means nothing; the target's does.
        stub = 'FUN_00000180@Mod'
        for version in 'AB':
            self.binary(f'versions/{version}', [('x', func('x', 1)), (stub, func('y', 2))])
            self.binary(f'versions/{version}', [('FUN_00000180', func('z', 3))], 'Mod.cro')
        self.write('src/code.bin/stub.c', func('FUN_00000180_AT_Mod', 2))
        self.assertIn(f'{stub} (src/code.bin/stub.c): A, B', self.run_3dsd('build', '.'))
        self.binary('versions/B', [('q', func('q', 9)), ('FUN_00000180', func('z', 3))], 'Mod.cro')
        self.assertNotIn(stub + ' (', self.run_3dsd('build', '.'))

    def test_bare_version_and_no_shared_source(self):
        shutil.rmtree(self.root / 'src')
        shutil.rmtree(self.root / 'include')
        shutil.rmtree(self.root / 'versions/B/src')
        (self.root / 'versions/B/config.yaml').unlink()
        self.run_3dsd('build', '.')
        self.assertEqual(self.matches('versions/A')['FUN_00100000'], 100.0)
        self.assertEqual(set(self.matches('versions/B').values()), {0.0})

    def test_versions_rebuild_apart(self):
        self.run_3dsd('build', '.')
        a, b = self.times('versions/A'), self.times('versions/B')
        self.run_3dsd('build', '.')
        self.assertEqual((a, b), (self.times('versions/A'), self.times('versions/B')))
        self.write('versions/B/config.yaml', 'defines: [VERSION=2, OTHER]\n')
        self.run_3dsd('build', '.')
        self.assertEqual(a, self.times('versions/A'))
        self.assertNotEqual(b, self.times('versions/B'))
        # A shared header rebuilds what includes it, in both.
        self.write('include/k.h', '#define K 7\n')
        self.run_3dsd('build', '.')
        after = self.times('versions/A')
        self.assertEqual({Path(p).name for p in a if '/build/' in p and p.endswith('.o')
                          and a[p] != after[p]}, {'Shared.c.o'})
        self.assertLess(self.matches('versions/B')['Shared'], 100.0)

    def test_replacing_later(self):
        (self.root / 'versions/B/src/code.bin/sub/Replaced.c').rename(self.root / 'held.c')
        self.run_3dsd('build', '.')
        self.assertLess(self.matches('versions/B')['Replaced'], 100.0)
        compare = self.run_3dsd('progress', '.', '--compare')
        self.assertRegex(compare, r'Replaced: A 100\.00%, B \d+\.\d+%')
        self.assertNotRegex(compare, r'  Shared: ')
        (self.root / 'held.c').rename(self.root / 'versions/B/src/code.bin/sub/Replaced.c')
        self.run_3dsd('build', '.')
        self.assertEqual(self.matches('versions/B')['Replaced'], 100.0)

    def test_renaming_versions(self):
        self.run_3dsd('build', '.')
        before = [(self.root / f'versions/{v}/out/report.json').read_text() for v in 'AB']
        self.run_3dsd('clean', '.')
        (self.root / 'versions/A').rename(self.root / 'versions/Z')
        self.run_3dsd('build', '.')
        after = [(self.root / f'versions/{v}/out/report.json').read_text() for v in 'ZB']
        self.assertEqual(before, after)

    def test_overlap_at_another_path(self):
        # The version's wins though the shared file is linked for another symbol.
        self.write('src/code.bin/sub/Replaced.c', func('Replaced', 4) + 'int common_state = 3;\n')
        self.write('src/code.bin/Shared.c', func('Shared', 1) + func('Replaced', 4))
        self.write('versions/B/src/code.bin/Else.c', func('Replaced', 5))
        for unused in ('src/code.bin/sub/Replaced.c', 'versions/B/src/code.bin/sub/Replaced.c'):
            (self.root / unused).unlink()
        out = self.run_3dsd('build', '.')
        self.assertIn('Replaced is defined by both Else.c and Shared.c; keeping Else.c', out)
        self.assertEqual(self.matches('versions/B')['Replaced'], 100.0)
        self.assertEqual(self.matches('versions/B')['Shared'], 100.0)
        self.assertEqual(self.matches('versions/A')['Replaced'], 100.0)

    def test_failures_and_missing_originals(self):
        self.write('src/code.bin/OnlyA.c', '#if VERSION == 1\n#error no\n#endif\n')
        (self.root / 'versions/C/orig').mkdir(parents=True)
        self.write('versions/C/orig/.gitkeep', '')
        (self.root / 'versions/C/symbols').mkdir()
        out = self.run_3dsd('build', '.', ok=False)
        self.assertIn('Build of A failed', out)
        self.assertIn('A: code.bin/OnlyA.c', out)
        self.assertIn('Failed: A', out)
        self.assertIn('Skipped, no originals in orig/: C', out)
        self.assertRegex(out, r'(?m)^  B  ')
        self.assertIn('no originals', self.run_3dsd('build', '.', '--version', 'C', ok=False))
        self.assertIn('no originals', self.run_3dsd('build', 'versions/C', ok=False))
        self.write('versions/A/config.yaml', 'defines: [VERSION=1]\n'
                   'code.bin: {ignored: [OnlyA.c]}\n')
        self.run_3dsd('build', '.')

    def test_selecting_versions(self):
        self.run_3dsd('build', 'versions/A')
        self.assertFalse((self.root / 'versions/B/build.ninja').exists())
        self.run_3dsd('build', '.', cwd=self.root / 'versions/B')
        for command in ('progress', 'split', 'ninja', 'objdiff', 'clean'):
            with self.subTest(command):
                out = self.run_3dsd(command, '.')
                self.assertIn('##### A #####', out)
                self.assertIn('##### B #####', out)
                self.assertNotIn('#####', self.run_3dsd(command, '.', '--version', 'B'))
                self.run_3dsd(command, 'versions/A', '--version', 'B', ok=False)
                self.run_3dsd(command, 'versions/Nope', ok=False)
                self.run_3dsd(command, '.', '--version', 'Nope', ok=False)
        self.run_3dsd('build', 'versions/A', '--version', 'B', ok=False)
        self.run_3dsd('build', 'versions/Nope', ok=False)
        self.run_3dsd('build', '.', '--roundtrip')
        self.assertEqual(self.run_3dsd('check', '.').count('MATCH: code.bin'), 2)

    def test_partial(self):
        out = self.run_3dsd('build', 'src/code.bin/Cond.c')
        self.assertEqual(len(re.findall(r'100\.00%.*Cond', out)), 2)
        self.assertNotIn('Shared.c', out)
        out = self.run_3dsd('build', 'src/code.bin/Cond.c', '--version', 'B')
        self.assertEqual(len(re.findall(r'100\.00%.*Cond', out)), 1)
        # B replaces this one, so only A uses the shared file.
        out = self.run_3dsd('build', 'src/code.bin/sub/Replaced.c')
        self.assertIn('is used by version B', out)
        self.assertEqual(len(re.findall(r'100\.00%.*Replaced', out)), 1)
        out = self.run_3dsd('build', 'versions/B/src/code.bin/sub/Replaced.c')
        self.assertNotIn('#####', out)
        self.assertRegex(out, r'100\.00%.*Replaced')
        self.run_3dsd('build', 'versions/B/src/code.bin/sub/Replaced.c', '--version', 'A', ok=False)
        self.run_3dsd('build', 'src/code.bin/sub/Replaced.c', '--version', 'B', ok=False)

    def test_moved_name_clash(self):
        csv = self.root / 'versions/B/symbols/code.bin.csv'
        csv.write_text(csv.read_text().replace('Extra', 'FUN_00100000'))
        out = self.run_3dsd('build', 'versions/B', ok=False)
        self.assertRegex(out, r'FUN_00100000: if the one at 001000\w\w .* rename the '
                              r'unidentified one at 00100000')

    def test_missing_csv(self):
        self.binary('versions/B', [('M', func('m', 1))], 'Mod.cro')
        (self.root / 'versions/B/symbols/Mod.cro.csv').unlink()
        out = self.run_3dsd('build', '.', ok=False)
        self.assertIn('No symbol CSV for 1 of 2 binaries', out)
        self.assertIn('symbols/Mod.cro.csv', out)
        self.assertIn('Failed: B', out)
        self.assertEqual(set(self.matches('versions/A').values()), {100.0})

    def test_two_config_names(self):
        self.write('versions/A/cc.yaml', '')
        self.assertIn('both a config.yaml and a cc.yaml', self.run_3dsd('build', '.', ok=False))


class References(ProjectTest):
    """What a function refers to counts towards its match."""

    def test_wrong_callee(self):
        def caller(name: str, callee: str) -> str:
            return f'int {callee}(int); int {name}(int x) {{ return {callee}(x) + 1; }}\n'

        self.write('config.yaml', CONFIG)
        functions = [('One', func('One', 1)), ('Two', func('Two', 2)),
                     ('Caller', caller('Caller', 'One'))]
        self.binary('.', functions)
        for name, source in functions:
            self.write(f'src/code.bin/{name}.c', source)
        self.run_3dsd('build', '.')
        self.assertEqual(set(self.matches('.').values()), {100.0})

        self.write('src/code.bin/Caller.c', caller('Caller', 'Two'))
        self.run_3dsd('build', '.')
        matches = self.matches('.')
        self.assertLess(matches.pop('Caller'), 100.0)
        self.assertEqual(set(matches.values()), {100.0})


class Settings(ProjectTest):
    """How the two configuration files, headers and dependencies combine."""

    def test_layers(self):
        self.write('config.yaml', CONFIG + '''
defines: [WHO=1, BASE=1]
dependencies:
  lib: {sources: ["."], include: ["."]}
code.bin:
  dependencies: [lib]
  "*.c": {cc: armcc_4.1_1049, flags: [-DSHARED_RULE]}
''')
        self.binary('versions/A', [('F', func('f', 1)), ('G', func('g', 2)), ('L', func('l', 3))])
        self.write('versions/A/config.yaml', '''
            defines: [WHO=2, 'TEXT="a, $b"']
            code.bin:
              F.c: {cc: armcc_4.1_1049, flags: [-DOWN_RULE]}
            ''')
        self.write('include/who.h', '#error shared header\n')
        self.write('versions/A/include/who.h', '#define FROM_VERSION\n')
        check = '#include "who.h"\n#include "lib.h"\n#if WHO != 2 || !BASE || !defined({0}) ' \
                '|| defined({1})\n#error wrong settings\n#endif\n' \
                '_Static_assert(sizeof(TEXT) == 6, "text");\n'
        self.write('src/code.bin/F.c', check.format('OWN_RULE', 'SHARED_RULE') + func('F', 1))
        self.write('src/code.bin/G.c', check.format('SHARED_RULE', 'OWN_RULE') + func('G', 2))
        self.write('deps/lib/lib.h', '#error shared dependency\n')
        self.write('versions/A/deps/lib/lib.h', '')
        self.write('versions/A/deps/lib/L.c', '#if WHO != 2\n#error no defines\n#endif\n'
                   + func('L', 3))
        self.run_3dsd('build', '.')
        self.assertEqual(self.matches('versions/A'), {'F': 100.0, 'G': 100.0, 'L': 100.0})
        self.run_3dsd('build', 'src/code.bin/F.c')

    def test_ignored_and_replaced(self):
        self.write('config.yaml', CONFIG + 'code.bin: {ignored: [wip/*]}\n')
        self.binary('versions/A', [('F', func('f', 1))])
        self.write('src/code.bin/wip/F.c', '#error shared\n')
        self.write('versions/A/src/code.bin/wip/F.c', func('F', 1))
        self.write('versions/A/src/code.bin/wip/G.c', '#error ignored\n')
        self.run_3dsd('build', '.')
        self.assertEqual(self.matches('versions/A'), {'F': 100.0})


class External(ProjectTest):
    """Code that is in different binaries in different versions."""

    def setUp(self):
        super().setUp()
        self.write('config.yaml', CONFIG + '''
code.bin:
  Indoor/*: {cc: armcc_4.1_1049, flags: [-DFOLDER_RULE]}
''')
        self.binary('versions/A', [('Main', func('m', 1)), ('In', func('i', 2))])
        self.binary('versions/B', [('Main', func('m', 1)), ('Pad', func('p', 8))])
        self.binary('versions/B', [('In', func('i', 2)), ('Com', func('c', 3))], 'Mod.cro')
        self.write('versions/B/config.yaml', '''
            code.bin: {ignored: [Indoor/*]}
            Mod.cro: {external: [code.bin/Indoor, "common/C*.c"]}
            ''')
        self.write('src/code.bin/Main.c', func('Main', 1))
        self.write('src/code.bin/Indoor/In.c', '#ifndef FOLDER_RULE\n#error\n#endif\n'
                   + func('In', 2))
        self.write('src/common/Com.c', func('Com', 3))

    def test_moved_to_a_module(self):
        out = self.run_3dsd('build', '.')
        self.assertEqual(self.matches('versions/A'), {'Main': 100.0, 'In': 100.0})
        self.assertEqual(self.matches('versions/B', 'Mod.cro'), {'In': 100.0, 'Com': 100.0})
        self.assertFalse((self.root / 'versions/B/build/code.bin/Indoor').exists())
        self.assertNotIn('claimed by no', out)

    def test_reports_unused_folders(self):
        self.write('src/cmmon/Com.c', func('Com', 3))
        self.write('src/common/deep/Other.c', func('Other', 3))
        out = self.run_3dsd('build', '.')
        self.assertIn('2 source folder(s)', out)
        self.assertRegex(out, r'(?m)^    src/cmmon$')
        self.assertRegex(out, r'(?m)^    src/common/deep$')

    def test_entry_matching_nothing(self):
        self.write('versions/B/config.yaml', 'Mod.cro: {external: [code.bin/Indor]}\n')
        out = self.run_3dsd('build', '.', ok=False)
        self.assertIn("'code.bin/Indor' matches no source file", out)
        self.assertIn('Failed: B', out)


class Conversion(ProjectTest):
    """A single project, alone and then inside a multi-version one."""

    def test_missing_csv(self):
        self.binary('.', [('F', func('f', 1))])
        self.write('config.yaml', CONFIG)
        (self.root / 'symbols/code.bin.csv').unlink()
        for command in ('build', 'progress', 'objdiff'):
            self.assertIn('symbols/code.bin.csv', self.run_3dsd(command, '.', ok=False))
        self.assertFalse((self.root / 'out/report.json').exists())

    def test_same_report_after_converting(self):
        self.binary('.', [('F', func('f', 1)), ('G', func('g', 2)), ('H', func('h', 3))])
        self.write('cc.yaml', CONFIG + 'code.bin: {ignored: [wip/*]}\n')
        self.write('include/k.h', '#define K 1\n')
        self.write('src/code.bin/F.c', '#include "k.h"\n' + func('F', 1).replace('n + 1', 'n + K'))
        self.write('src/code.bin/many.c', func('G', 7) + func('H', 3))
        self.write('src/code.bin/wip/G.c', '#error ignored\n')
        self.run_3dsd('build', '.')
        report = (self.root / 'out/report.json').read_text()

        single = self.root
        self.root = single.parent / 'all'
        self.toolchain(self.root)
        (self.root / 'versions').mkdir()
        single.rename(self.root / 'versions/A')
        self.write('config.yaml', '')
        converted = self.root / 'versions/A/out/report.json'
        self.run_3dsd('build', '.')
        self.assertEqual(converted.read_text(), report)

        for path in ('src/code.bin/F.c', 'include/k.h', 'src/code.bin/many.c'):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / 'versions/A' / path).rename(self.root / path)
        self.run_3dsd('build', '.')
        self.assertEqual(converted.read_text(), report)

    def test_version_option_needs_versions(self):
        self.binary('.', [('F', func('f', 1))])
        self.write('config.yaml', CONFIG)
        self.run_3dsd('build', '.')
        for command in ('build', 'progress', 'clean'):
            self.assertIn('multi-version', self.run_3dsd(command, '.', '--version', 'A', ok=False))


if __name__ == '__main__':
    unittest.main()
