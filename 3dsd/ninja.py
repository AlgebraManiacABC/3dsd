"""build.ninja generation.

The graph depends only on the project's settings -- config.yaml, the symbol
CSVs, the originals and 3dsd's own code -- never on a compiled object.
build.ninja is an output of exactly those, so ninja regenerates it (a quick
Python run, no compiling) before anything else whenever one changes, and
every stale source then compiles once, with the current flags.

Which objects the objdiff base links, and in what order, does depend on the
symbols the objects define. That choice is made when `link-base` runs: its
step takes every object of the binary and keeps those that claim a symbol
(`objdiff.link_selected_base`). Were build.ninja to depend on the objects
instead, a source that failed with its old flags would block the
regeneration that would give it new ones. For the same reason `link-in-situ`
picks the compiled functions it links when it runs, from objdiff's report
(insitu.py).
"""

import hashlib
import os
import shlex
import subprocess
import sys
from pathlib import Path

from .config import INCLUDE_DIR, ProjectConfig
from .layout import SYMBOLS_DIR, config_file
from .references import relocs_file
from .split import split_stamp
from .util import posix

_PACKAGE_DIR = Path(__file__).parent
_LINKER_LD = _PACKAGE_DIR / 'linker.ld'
_BASE_LD = _PACKAGE_DIR / 'base.ld'

_RULES = [
    '# === Rules ===',
    '',
    'rule compile',
    '  command = $tool compile --source $in --output $out --cc $cc_path $flags_arg',
    '  depfile = $out.d',
    '  deps = gcc',
    '  description = CC $desc',
    '',
    'rule regen',
    '  command = $tool ninja . $regen_args',
    '  generator = 1',
    '  description = REGEN build.ninja',
    '',
    # restat: a report that changed for other binaries relinks nothing here.
    'rule link_in_situ',
    '  command = $tool link-in-situ . --binary $binary --ld $ld --report $report --output $out',
    '  restat = 1',
    '  description = LINK $out',
    '',
    'rule to_binary',
    '  command = $objcopy $in -O binary $out',
    '  description = BIN $out',
    '',
    'rule cro_from_elf',
    ('  command = $tool cro-from-elf --linked $in --original $original --output $out'
     ' --objcopy $objcopy'),
    '  description = CRO $out',
    '',
    # The step picks its own objects, so the command names only the binary.
    # The rspfile is not read; ninja hashes its content with the command, so
    # a source added or removed relinks even when every object left is older
    # than the base. restat: an unchanged base leaves the target and report
    # alone.
    'rule link_base',
    '  command = $tool link-base . --binary $binary --ld $ld --output $out',
    '  rspfile = $out.objects',
    '  rspfile_content = $in_newline',
    '  restat = 1',
    '  description = LINK_BASE $out',
    '',
    'rule objdiff_target',
    '  command = $tool objdiff-target . --binary $binary --output $out',
    '  description = TARGET $binary',
    '',
    'rule objdiff_json',
    '  command = $tool objdiff-json --output $out $units',
    '  description = OBJDIFF $out',
    '',
    'rule report',
    '  command = $tool report --tools $tools --output $out',
    '  description = REPORT $out',
    '',
    'rule verify',
    '  command = $tool check-file --original $original --built $in --binary $desc --stamp $out',
    '  description = VERIFY $desc',
    '',
]


def _escape_ninja(s: str) -> str:
    return s.replace('$', '$$').replace(' ', '$ ').replace(':', '$:')


def _escape_all(paths: list[str]) -> str:
    return ' '.join(_escape_ninja(p) for p in paths)


def _quote(arg: str) -> str:
    """One argument, quoted for the shell ninja runs a command with, if any."""
    return subprocess.list2cmdline([arg]) if os.name == 'nt' else shlex.quote(arg)


def _config_files(config: ProjectConfig) -> list[Path]:
    """The project's configuration file, and for a version the shared one."""
    return [f for f in map(config_file, config.settings.folders) if f]


class _NinjaWriter:
    """Accumulates build.ninja lines and the targets the phony rules need."""

    def __init__(self, config: ProjectConfig, in_situ: bool):
        self.config = config
        self.in_situ = in_situ
        self.lines: list[str] = []
        self.default_targets: list[str] = []
        self.compile_targets: list[str] = []
        self.base_elf_targets: list[str] = []
        #: `(binary, target ELF, base ELF)` for objdiff.json.
        self.units: list[tuple[str, str, str]] = []

    def rel(self, p: Path) -> str:
        """Make a path relative to working_dir for the ninja file."""
        return self.config.rel(p)

    def config_inputs(self) -> list[str]:
        """The project settings and pipeline code everything generated reads."""
        config = self.config
        # The globs are expanded now, so a new CSV or module is tracked only
        # from the next regeneration. Adding a module means editing one that
        # imports it, which regenerates anyway.
        inputs = [*_config_files(config), *config.originals,
                  *(f for f in (config.working_dir / SYMBOLS_DIR).iterdir() if f.is_file()),
                  *sorted(_PACKAGE_DIR.glob('*.py'))]
        return [self.rel(p) for p in inputs]

    def emit(self, *lines: str):
        self.lines.extend(lines)

    def binary(self, bin_name: str):
        """Emit every build statement for one binary."""
        config = self.config
        self.emit(f'# === {bin_name} ===', '')

        # Every source is compiled, whether or not it claims a symbol yet: its
        # object is what says which symbols it defines.
        sources = sorted((config.src_key(bin_name, src), src)
                         for src in config.sources.get(bin_name, []))
        bin_objects = []
        for src_key, src_path in sources:
            build_o = self.rel(config.obj_path(bin_name, src_key))
            bin_objects.append(build_o)
            self._compile(bin_name, src_path, src_key, build_o)
        self.compile_targets.extend(bin_objects)

        # The objdiff base ELF is the progress path. The step reads every
        # object and links those that claim a symbol, in the order of their
        # first symbol; with none it leaves an empty file, read as no base.
        # The CSVs and 3dsd's code decide that selection, and base.ld which
        # sections the base ends up with, so editing any of them relinks.
        # Without base.ld here the old base survives and pairs against
        # sections the new script no longer emits -- a data section renamed
        # there read as 0% matched until a full clean.
        base_elf = self.rel(config.out_dir / 'objdiff_base' / bin_name)
        self.emit(f'build {_escape_ninja(base_elf)}: link_base {_escape_all(bin_objects)}'
                  f' | {_escape_all(self.config_inputs())} {_escape_ninja(self.rel(_BASE_LD))}',
                  f'  binary = {_escape_ninja(bin_name)}',
                  '')
        self.base_elf_targets.append(base_elf)

        # The target ELF takes its relocations from the base and its data
        # symbols from every object (`get_decompiled_data`), not only those
        # the base links.
        target_elf = self.rel(config.out_dir / 'objdiff_target' / bin_name)
        self.emit(f'build {_escape_ninja(target_elf)}: objdiff_target {_escape_ninja(base_elf)}'
                  f' | {_escape_all(bin_objects + self.config_inputs())}',
                  f'  binary = {_escape_ninja(bin_name)}',
                  '')
        self.units.append((bin_name, target_elf, base_elf))

        if self.in_situ:
            self._relink(bin_name, base_elf)

    def _compile(self, bin_name: str, src_path: Path, src_key: str, build_o: str):
        cc_path, flags = self.config.get_cc(bin_name, src_key)
        version = f'{self.config.version}: ' if self.config.version else ''
        flags_arg = '--flags=' + ','.join(flags) if flags else ''
        # Apart from the flags, whose list is split on commas, and quoted: a
        # define's value may hold anything.
        for define in self.config.settings.define_flags:
            flags_arg += ' ' + _quote(f'--define={define[2:]}').replace('$', '$$')
        self.emit(f'build {_escape_ninja(build_o)}: compile {_escape_ninja(self.rel(src_path))}',
                  f'  cc_path = {posix(cc_path.resolve())}',
                  f'  flags_arg = {flags_arg}',
                  f'  desc = {version}{bin_name}/{src_key}',
                  '')

    def _relink(self, bin_name: str, base_elf: str):
        """Rebuild the original in situ, flatten to a binary, and verify it.

        The step links the split originals, less those objdiff's report says
        the compiled code matches, so it depends on the report. The split is
        not a ninja step; its stamp stands for all of its objects. The verify
        stamp is the default target, so a mismatch fails the build.
        """
        config = self.config
        linked = self.rel(config.link_dir / f'{bin_name}_linked')
        report = self.rel(config.out_dir / 'report.json')
        relocs = relocs_file(config, bin_name)
        inputs = [report, self.rel(split_stamp(config, bin_name)), *self.config_inputs(),
                  *([self.rel(relocs)] if relocs.is_file() else []),
                  self.rel(_LINKER_LD), self.rel(config.ld_path())]
        self.emit(f'build {_escape_ninja(linked)}: link_in_situ {_escape_ninja(base_elf)}'
                  f' | {_escape_all(inputs)}',
                  f'  binary = {_escape_ninja(bin_name)}',
                  f'  report = {_escape_ninja(report)}',
                  '')

        orig_file = next((p for p in config.originals if p.name == bin_name), None)
        final_bin = self.rel(config.out_dir / bin_name)
        if '.cro' in bin_name:
            if orig_file is None:
                raise RuntimeError(f"No original for {bin_name} in {config.originals}")
            self.emit(f'build {_escape_ninja(final_bin)}: cro_from_elf {_escape_ninja(linked)}',
                      f'  original = {self.rel(orig_file)}',
                      '')
        else:
            self.emit(f'build {_escape_ninja(final_bin)}: to_binary {_escape_ninja(linked)}',
                      '')

        if orig_file is None:
            self.default_targets.append(final_bin)
            return
        original = self.rel(orig_file)
        stamp = self.rel(config.out_dir / f'{bin_name}.verified')
        self.emit(f'build {_escape_ninja(stamp)}: verify {_escape_ninja(final_bin)}'
                  f' | {_escape_ninja(original)}',
                  f'  original = {original}',
                  f'  desc = {bin_name}',
                  '')
        self.default_targets.append(stamp)

    def report(self):
        """objdiff.json and the progress report measured from it.

        Both are ninja outputs so a build with nothing changed skips them, and
        their time shows in ninja's own log. objdiff.json lists every base;
        whether one was linked or left empty is only known once it is, so it
        depends on them and `objdiff-json` leaves out the empty ones.
        """
        if not self.units:
            return
        units = ' '.join(f'--unit {_escape_ninja(name)} {_escape_ninja(target)} '
                         f'{_escape_ninja(base)}' for name, target, base in self.units)
        bases = [b for _, _, b in self.units]
        writer = self.rel(_PACKAGE_DIR / 'objdiff.py')
        self.emit(f'build objdiff.json: objdiff_json | {_escape_all([*bases, writer])}',
                  f'  units = {units}',
                  '')
        inputs = [t for _, t, _ in self.units] + bases
        report = self.rel(self.config.out_dir / 'report.json')
        self.emit(f'build {_escape_ninja(report)}: report objdiff.json {_escape_all(inputs)}',
                  '')
        self.emit(f'build progress: phony {_escape_ninja(report)}', '')
        self.default_targets.append(report)

    def regen(self, regen_args: str):
        """build.ninja, rebuilt from the project's settings and nothing else.

        No object is an input: ninja brings build.ninja up to date before
        anything else, so one would make it compile with the old flags first
        -- and a source those flags fail on could never get new ones.

        Sources added or removed are not visible to ninja here; `3dsd build`
        catches them with `manifest_is_current`. Source directories are left
        out as inputs on purpose: an editor that saves by renaming changes
        its directory's mtime on every save, and each would regenerate.
        """
        inputs = [*self.config_inputs(), self.rel(_BASE_LD), self.rel(_LINKER_LD)]
        self.emit(f'build build.ninja: regen | {_escape_all(inputs)}',
                  f'  regen_args = {regen_args}',
                  '')

    def phonies(self):
        """The `compile` and `objdiff` aliases and the default targets."""
        if self.compile_targets:
            self.emit(f'build compile: phony {_escape_all(self.compile_targets)}', '')
        if self.units:
            elfs = self.base_elf_targets + [t for _, t, _ in self.units]
            self.emit(f'build objdiff: phony {_escape_all(elfs)} objdiff.json', '')
        if self.default_targets:
            self.emit(f'default {_escape_all(self.default_targets)}', '')


def manifest_header(config: ProjectConfig, in_situ: bool) -> str:
    """The line identifying what a build.ninja was generated for.

    `3dsd build` regenerates only when this differs: ninja keeps the manifest
    current as the settings change, but cannot see a source added or
    removed, a different mode, or a manifest written by an older 3dsd.
    """
    files = sorted(f'{b}/{config.src_key(b, s)}'
                   for b, srcs in config.sources.items() for s in srcs)
    if config.version:
        # The same key may be the shared file or a version's replacement of
        # it, and either folder may gain a configuration or an include/.
        files += sorted(f'{b}/{config.rel(s)}' for b, srcs in config.sources.items()
                        for s in srcs)
        files += [config.rel(f) for f in _config_files(config)]
        files += [config.rel(f) for f in config.settings.folders if (f / INCLUDE_DIR).is_dir()]
    files += [config.rel(f) for f in sorted(config.originals)]  # static.crs may come and go
    if in_situ:  # each is an input of its binary's link
        files += [config.rel(f) for b in sorted(config.binaries)
                  if (f := relocs_file(config, b)).is_file()]
    digest = hashlib.sha1('\n'.join(files).encode()).hexdigest()[:16]
    return (f'# 3dsd manifest v5 in-situ={int(in_situ)} '
            f'binary={config.single_binary or "*"} sources={digest}')


def manifest_is_current(config: ProjectConfig, in_situ: bool) -> bool:
    """Whether build.ninja exists and was generated for this project state."""
    try:
        path = config.working_dir / 'build.ninja'
        with path.open(encoding='utf-8', errors='replace') as f:
            f.readline()
            return f.readline().rstrip('\n') == manifest_header(config, in_situ)
    except OSError:
        return False


def generate_ninja(config: ProjectConfig, in_situ: bool = False):
    """Generate build.ninja for the project.

    By default the graph carries only what decomp progress needs: each source
    compiled to its own object, those objects linked into the objdiff base
    ELF, the objdiff target cut from the original binary and the symbol CSV,
    objdiff.json, and objdiff-cli's report on them (out/report.json). Nothing
    in the progress path needs the split.

    Nothing here reads a compiled object, so generating is quick and never
    waits on a compile: which objects the base links is decided when it is
    linked (`objdiff.link_selected_base`).

    `in_situ` adds the in-situ rebuild on top: the split objects linked back
    together, with compiled code in place of those it matches, flattened (or
    rebuilt as a CRO), and hashed against the original. It tests the pipeline
    and the claim that each function matches rather than measuring progress,
    and it costs a link of every symbol in the binary (72,000 objects for
    ACNL's code.bin), so it is opt-in.
    """
    ninja_path = config.working_dir / 'build.ninja'
    pipeline_dir = _PACKAGE_DIR.parent.resolve()
    python = posix(Path(sys.executable).resolve())

    # '3dsd' is not a valid Python identifier, so the package is loaded via
    # importlib instead of `-m`, which would also need it on sys.path.
    loader = (f"import sys, importlib; sys.path.insert(0, {posix(pipeline_dir)!r}); "
              f"importlib.import_module('3dsd.__main__').main()")
    tool_cmd = f'"{python}" -c "{loader}"'

    (config.out_dir / 'objdiff_base').mkdir(parents=True, exist_ok=True)

    regen_args = ' '.join(
        (['--in-situ'] if in_situ else [])
        + ([f'--single-binary "{config.single_binary}"'] if config.single_binary else []))

    out = _NinjaWriter(config, in_situ)
    out.emit('# Generated by 3dsd ninja — do not edit',
             manifest_header(config, in_situ),
             'ninja_required_version = 1.3',
             '',
             f'ld = {posix(config.ld_path().resolve())}',
             f'objcopy = {posix(config.objcopy_path().resolve())}',
             f'tool = {tool_cmd}',
             f'tools = {_escape_ninja(config.rel(config.tool_dir))}',
             '',
             *_RULES)
    for bin_name in config.binaries:
        out.binary(bin_name)
    out.report()
    out.regen(regen_args)
    out.phonies()

    ninja_path.write_text('\n'.join(out.lines) + '\n', encoding='utf-8')
    mode = 'progress + in-situ rebuild' if in_situ else 'decomp progress'
    where = f'{config.version}: ' if config.version else ''
    print(f"{where}Generated {ninja_path.name} ({mode}).")
