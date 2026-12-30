"""Project loading: binaries, symbols, sources and compilers."""

import contextlib
import csv
import fnmatch
import os
import re
import subprocess
from pathlib import Path

from .compiler import SymbolInfo, discover_symbols
from .ctrtype import CRO, CTRBinary, ExHeader
from .layout import (
    CONFIG_FILE,
    ORIG_DIR,
    SYMBOLS_DIR,
    config_file,
    has_originals,
    shared_root,
)
from .settings import (
    DEP_PREFIX,
    EXTERNAL_PREFIX,
    SOURCE_DIR,
    Dependency,
    Settings,
    SourceTree,
)
from .util import BinaryReader, PipelineError, Symbol, listing, sanitize, warn

# Generated directory names, relative to the project working directory.
# Shared with clean.py so the two cannot drift apart.
BUILD_DIR = 'build'
SPLIT_DIR = 'split'
LINK_DIR = 'link'
OUT_DIR = 'out'
INCLUDE_DIR = 'include'


class ProjectConfig:  # pylint: disable=too-many-instance-attributes
    """Loaded project state: binaries, symbols, sources, compiler config, paths."""

    def __init__(self, working_dir: Path,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 originals: list[Path],
                 exheader: ExHeader | None,
                 binaries: dict[str, CTRBinary],
                 sources: dict[str, list[Path]],
                 build_dir: Path, split_dir: Path, link_dir: Path,
                 out_dir: Path, tool_dir: Path,
                 symbols: dict[str, list[Symbol]],
                 settings: Settings):
        self.working_dir = working_dir
        self.originals = originals
        self.exheader = exheader
        self.binaries = binaries
        self.sources = sources
        self.build_dir = build_dir
        self.split_dir = split_dir
        self.link_dir = link_dir
        self.out_dir = out_dir
        self.tool_dir = tool_dir
        self.symbols = symbols
        # Mapping rows (`$a`/`$t`/`$d`) from the symbol CSVs, kept apart from
        # the symbols: they mark what kind of bytes follow, they name nothing.
        self.markers: dict[str, list[Symbol]] = {}
        self.settings = settings
        self.deps = settings.deps
        # The binary `--single-binary` narrowed the project to, if any.
        self.single_binary: str | None = None
        self._verified_ccs: set[str] = set()
        # {binary: {src_key: {symbol: SymbolInfo}}}, one parse per object.
        self._symbol_info: dict[str, dict[str, dict[str, SymbolInfo]]] = {}

    @classmethod
    def load(cls, working_dir: Path, single_binary: str | None = None,  # pylint: disable=too-many-locals
             survey: bool = False) -> "ProjectConfig":
        """Read the project at `working_dir`, optionally narrowed to one binary.

        `working_dir` may be one version of a multi-version project, which then
        supplies the shared settings, sources, headers, dependencies and tools.
        With `survey`, a version whose originals are missing is loaded without
        them: enough to see its names and sources, not to build it.
        """
        # Anchor the project absolutely before deriving anything from it. Two
        # different relative bases otherwise collide: paths built here are
        # relative to the caller's cwd, but the compile runs with cwd set to
        # the project (ninja's own directory, which partial builds match so
        # `-Iinclude` resolves the same way). A relative `3dsd build
        # versions/X` therefore handed subprocess a compiler path that only
        # existed one directory up -- ENOENT on a file the pipeline had just
        # confirmed. The ninja generator re-relativises for build.ninja, so
        # what lands in the build graph is unchanged.
        working_dir = working_dir.resolve()
        shared = shared_root(working_dir)
        orig_dir = working_dir / ORIG_DIR
        build_dir = working_dir / BUILD_DIR
        split_dir = working_dir / SPLIT_DIR
        link_dir = working_dir / LINK_DIR
        out_dir = working_dir / OUT_DIR
        tool_dir = (shared or working_dir) / 'tools'
        sym_dir = working_dir / SYMBOLS_DIR

        originals, exh, binaries = [], None, {}
        if not survey or has_originals(working_dir):
            _check_dirs(working_dir, orig_dir, tool_dir, sym_dir, shared is not None)
            if shared is not None and not has_originals(working_dir):
                raise PipelineError(f"Version {working_dir.name} has no originals: "
                                    f"{orig_dir} is empty.")
            for d in [build_dir, split_dir, link_dir, out_dir]:
                d.mkdir(parents=True, exist_ok=True)
            originals = [f for f in orig_dir.rglob('*') if f.is_file()]
            exh, binaries = _gather_binaries(orig_dir, single_binary)

        symbols, markers = _load_symbols(sym_dir, binaries, single_binary, shared is not None)
        _check_symbol_files(working_dir, binaries, symbols)

        # A version compiles the shared source of the binaries it has; without
        # its originals, its symbol CSVs say which those are.
        wanted = None if shared is None else set(binaries) or set(symbols)
        settings = Settings.load([working_dir] if shared is None else [working_dir, shared])
        tree = SourceTree(settings, wanted, single_binary)
        settings.expand(tree)
        sources = tree.sources()
        _add_dep_sources(sources, settings, binaries, single_binary)

        config = cls(working_dir, originals, exh, binaries, sources,
                     build_dir, split_dir, link_dir, out_dir, tool_dir, symbols, settings)
        config.markers = markers
        config.single_binary = single_binary
        return config

    @property
    def shared_dir(self) -> Path | None:
        """The multi-version project this is a version of; None for a single project."""
        folders = self.settings.folders
        return folders[1] if len(folders) > 1 else None

    @property
    def version(self) -> str | None:
        """This version's name, in a multi-version project."""
        return self.working_dir.name if self.shared_dir else None

    def is_shared(self, path: Path) -> bool:
        """Whether a source is in the shared src/, compiled for every version."""
        return self.shared_dir is not None and (self.shared_dir / SOURCE_DIR) in path.parents

    def is_own(self, path: Path) -> bool:
        """Whether a source is in a version's src/, compiled for it alone."""
        return self.shared_dir is not None and (self.working_dir / SOURCE_DIR) in path.parents

    def rel(self, path: Path) -> str:
        """A path as commands run in the project folder name it.

        Relative inside the project, and for a version, inside the project
        that holds it (`../../src/...`); absolute anywhere else.
        """
        try:
            return path.relative_to(self.working_dir).as_posix()
        except ValueError:
            pass
        if self.shared_dir is not None and self.shared_dir in path.parents:
            return Path(os.path.relpath(path, self.working_dir)).as_posix()
        return path.as_posix()

    def src_key(self, binary_name: str, path: Path) -> str:
        """Identify a source by its path relative to `src/<binary>/`.

        Two files with the same name in different directories -- or a `.c` and
        a `.cpp` sharing a stem -- are different translation units, so the
        relative path, not the stem, is what keys compiler config, object
        paths and the source map.
        """
        for dep in self.deps.values():
            try:
                return dep.src_key(path)
            except ValueError:
                continue
        for folder in self.settings.folders:
            with contextlib.suppress(ValueError):
                return path.relative_to(folder / SOURCE_DIR / binary_name).as_posix()
        for folder in self.settings.folders:
            with contextlib.suppress(ValueError):
                below = path.relative_to(folder / SOURCE_DIR).as_posix()
                return f'{EXTERNAL_PREFIX}/{below}'
        return path.name

    def get_cc(self, binary_name: str, source_name: str) -> tuple[Path, list[str]]:
        """Return (compiler_path, flags) for a source, keyed by `src_key`.

        Falls back to the bare file name so config.yaml may name a file without
        spelling out the directory it sits in.
        """
        d = self.settings.lookup(binary_name, source_name, self._dependency_of(source_name))
        if not d:
            raise PipelineError(f"No compiler config for {source_name} and no default!")
        cc_name = d['cc']
        flags = self._localize_includes(d.get('flags', []))

        # The project's own include/ is on the search path for every source,
        # ahead of any dependency or toolchain headers. A decomp keeps its
        # reconstructed types there, and without this each file had to count
        # directories back to it -- `#include "../../../include/types.h"` --
        # which encodes a file's location in its contents and breaks the
        # moment the file moves. Project-relative, because both compile paths
        # run with the project as their working directory.
        # A version's own headers come before the shared ones.
        for folder in self.settings.folders:
            project_include = f'-I{self.rel(folder / INCLUDE_DIR)}'
            if (folder / INCLUDE_DIR).is_dir() and project_include not in flags:
                flags.append(project_include)

        # Every source built for this binary can include the headers of every
        # dependency the binary declares, so game code reaches its headers and
        # one dependency reaches another's.
        for consumed in self.settings.binary_deps(binary_name):
            flags += [f'-I{self.rel(consumed.root / inc)}' for inc in consumed.include_dirs]

        if cc_name in self.settings.compilers:
            cc = _install_cc(cc_name, self.settings.compilers[cc_name], flags)
        elif (self.tool_dir / cc_name).is_dir():
            cc = _install_cc(cc_name, self.tool_dir / cc_name, flags)
        elif (found := _find_executable(self.tool_dir / cc_name)) is not None:
            cc = found
        else:
            raise PipelineError(
                f"Compiler '{cc_name}' not found in {self.tool_dir}.\n"
                f"  Set its install directory in config.yaml, e.g.:\n"
                f"  compilers:\n"
                f"    {cc_name}: C:/path/to/armcc/4.1/b1049")

        self._verify_cc(cc_name, cc)
        return cc, flags

    def _localize_includes(self, flags: list[str]) -> list[str]:
        """Look for each relative -I path in `flags` in the version, then the shared folder.

        Commands run in the version's folder, but a setting may be written for
        either place, and headers move from one to the other. A path neither
        has is passed on as it is written.
        """
        if self.shared_dir is None:
            return list(flags)
        out = []
        rest = iter(flags)
        for flag in rest:
            option, path = flag[:2], flag[2:]
            if option not in ('-I', '-J'):
                out.append(flag)
                continue
            path = path or next(rest, '')
            found = [path] if (self.working_dir / path).is_dir() else []
            if not Path(path).is_absolute() and (self.shared_dir / path).is_dir():
                found.append(self.rel(self.shared_dir / path))
            out += [f'{option}{p}' for p in found or [path]]
        return out

    def _dependency_of(self, src_key: str) -> Dependency | None:
        """The dependency a `_deps/<name>/...` key belongs to, if any."""
        if not src_key.startswith(f'{DEP_PREFIX}/'):
            return None
        name = src_key.split('/', 2)[1]
        return self.deps.get(name)

    def _verify_cc(self, cc_name: str, cc_path: Path):
        """Check the compiler binary reports the version encoded in its name."""
        if cc_name in self._verified_ccs:
            return
        m = re.fullmatch(r'armcc_(\d+\.\d+)_(\d+)', cc_name)
        if m:
            version, build = m.groups()
            try:
                r = subprocess.run([str(cc_path), '--vsn'], capture_output=True,
                                   text=True, timeout=30, check=False)
            except OSError as e:
                raise PipelineError(f"Cannot run compiler '{cc_path}': {e}") from e
            text = (r.stdout or '') + (r.stderr or '')
            reported = text.strip().splitlines()[0] if text.strip() else '(no output)'
            if version not in text or f'Build {build}' not in text:
                raise PipelineError(
                    f"Compiler version mismatch for '{cc_name}':\n"
                    f"  expected {version} [Build {build}]\n"
                    f"  but {cc_path} reports: {reported}")
        self._verified_ccs.add(cc_name)

    def ld_path(self) -> Path:
        """GNU ld in tools/ (extensionless; the OS supplies .exe)."""
        return self.tool_dir / 'ld'

    def objcopy_path(self) -> Path:
        """GNU objcopy in tools/ (extensionless; the OS supplies .exe)."""
        return self.tool_dir / 'objcopy'

    def obj_path(self, bin_name: str, src_key: str) -> Path:
        """Object file for a source, mirroring its position under `src/`.

        The extension is kept before the `.o` so `foo.c` and `foo.cpp` in the
        same directory do not fight over one object.
        """
        return self.build_dir / bin_name / f'{src_key}.o'

    def get_decompiled_data(self, bin_name: str) -> dict[str, str]:
        """Map data objects this project's sources define to their section.

        Read from the same cached objects `get_source_map` uses, so
        it costs nothing extra; it just keeps the data symbols the walk turns
        up alongside the functions, which `base.ld` routes away from .text.

        A name in here means "we compiled this data object from source". Cross
        it with the symbol CSV -- which says where the original keeps it -- and
        the intersection is the data worth comparing. Anything the compiler
        invented (string literals, vtables, `__ARM_common_*` helpers) is absent
        from the CSV, and anything still undecompiled is absent from here.
        """
        found: dict[str, str] = {}
        for symbols in self._discovered_symbols(bin_name).values():
            for name, info in symbols.items():
                if info.segment != '.text':
                    found[sanitize(name)] = info.segment
        return found

    def shared_symbols(self) -> list[tuple[Path, set[str]]]:
        """`(source, names)` for each shared source this version has compiled."""
        out = []
        for bin_name, sources in self.sources.items():
            shared = [p for p in sources if self.is_shared(p)]
            found = self._discovered_symbols(bin_name) if shared else {}
            out += [(p, {sanitize(n) for n in found.get(self.src_key(bin_name, p), ())})
                    for p in shared]
        return out

    def _discovered_symbols(self, bin_name: str) -> dict[str, dict[str, SymbolInfo]]:
        """`{src_key: {symbol: SymbolInfo}}` for every object already compiled.

        Cached because `get_source_map` and `get_decompiled_data` both want it
        and each object is worth parsing once per run. This never compiles:
        ninja does, and runs the steps that read objects (`link-base`,
        `objdiff-target`) only once every object of the binary is built. An
        object not built yet, or whose compile failed, is simply absent.
        """
        cached = self._symbol_info.get(bin_name)
        if cached is not None:
            return cached
        cached = {}
        for src in self.sources.get(bin_name, []):
            key = self.src_key(bin_name, src)
            build_o = self.obj_path(bin_name, key)
            # Empty: a failed compile from before failures removed the object.
            if build_o.exists() and build_o.stat().st_size > 0:
                cached[key] = discover_symbols(build_o)
        self._symbol_info[bin_name] = cached
        return cached

    def get_source_map(self, bin_name: str) -> dict[str, tuple[Path, str]]:
        """Return {sym_name: (source_path, src_key)} for every symbol a source
        provides.

        Read from the objects ninja compiled, so a symbol is claimed no matter
        whether it sits alone in a file named after it, among a hundred others
        in one translation unit, or in a C++ file under a mangled name.
        """
        sources = {self.src_key(bin_name, s): s
                   for s in self.sources.get(bin_name, [])}
        all_syms = {sanitize(sym.name) for sym in self.symbols.get(bin_name, [])
                    if sym.addr >= 0}

        # A source without an object yet can still claim the symbol it is
        # named after below; ninja compiles it before the link either way.
        symbols_by_key = self._discovered_symbols(bin_name)

        discovered: dict[str, list[str]] = {}
        vague_by_key: dict[str, set[str]] = {}
        for key in sorted(sources):
            info = symbols_by_key.get(key, {})
            vague_by_key[key] = {sanitize(n) for n, i in info.items() if i.vague}
            discovered[key] = [sanitize(n) for n in info]
            # A dependency file contributing nothing is normal -- a game uses
            # a fraction of a shared library, and plenty of it compiles away
            # entirely behind #ifdefs. Only the project's own sources are
            # worth warning about; dependencies get a summary instead, as does
            # source shared by versions, any of which may lack the function.
            if (not info and key in symbols_by_key
                    and sanitize(sources[key].stem) not in all_syms
                    and not key.startswith(f'{DEP_PREFIX}/')
                    and not self.is_shared(sources[key])):
                warn(f"{key} defines no symbols.")

        shared = {k for k, path in sources.items() if self.is_shared(path)}
        owner = _assign_owners(sources, discovered, vague_by_key, all_syms, shared)
        if shared:
            names = {s for k in shared for s in discovered[k]}
            print(f"  shared: {len(names & all_syms):,} of {len(names):,} symbols "
                  f"are in {SYMBOLS_DIR}/{bin_name}.csv")
        vendored = sorted(k for k in sources if k.startswith(f'{DEP_PREFIX}/'))
        self._report_deps(bin_name, vendored, discovered, owner)
        return {sym: (sources[key], key) for sym, key in owner.items()}

    def _report_deps(self, bin_name: str, vendored: list[str],
                     discovered: dict[str, list[str]], owner: dict[str, str]):
        """One summary line per dependency, instead of per-file warnings.

        A dependency usually defines far more than any one game uses, so a file
        that claims nothing is normal and not worth warning about. The counts
        are still worth printing: a dependency contributing zero almost always
        means the binary's CSV does not use its symbol names, which
        is otherwise invisible.
        """
        for name, dep in self.deps.items():
            prefix = f'{DEP_PREFIX}/{name}/'
            keys = [k for k in vendored if k.startswith(prefix)]
            if not keys:
                continue
            found = len({s for k in keys for s in discovered[k]})
            claimed = sum(1 for k in owner.values() if k.startswith(prefix))
            rev = f' @{dep.revision}' if dep.revision else ''
            print(f"  {name}{rev}: {claimed} of {found} discovered symbols "
                  f"are in symbols/{bin_name}.csv")


def _assign_owners(sources: dict[str, Path], discovered: dict[str, list[str]],
                   vague_by_key: dict[str, set[str]], all_syms: set[str],
                   shared: set[str]) -> dict[str, str]:
    """Decide which source owns each symbol: `{symbol: src_key}`.

    A file named after a symbol owns it, even if another translation unit
    also happens to define it. Only then are the remaining sections of each
    file handed out, so adding a multi-function file cannot quietly take
    symbols away from the files dedicated to them.

    The project's own sources go first in both passes: a vendored file must
    never take a symbol away from the file the project wrote for it. Sort
    order cannot express this -- '_' falls between the upper and lower case
    letters -- so the two origins are partitioned explicitly. In the same way
    a version's own files go before the `shared` ones, and a binary's own
    before those it claims with `external:`.
    """
    owner: dict[str, str] = {}
    folded: list[str] = []

    def claim(sym: str, key: str):
        if sym not in all_syms:
            return
        if sym not in owner:
            owner[sym] = key
            return
        if owner[sym] == key:
            return
        # A vtable, an RTTI record or a template instantiation is emitted by
        # every translation unit that needs it, and the linker folds the
        # copies into the one the original binary has. Both sides being
        # vague-linkage means the duplication is C++ working as specified, so
        # it is counted, not warned about; a strong definition on either side
        # is a real clash.
        if sym in vague_by_key.get(key, ()) and sym in vague_by_key.get(owner[sym], ()):
            folded.append(sym)
            return
        warn(f"{sym} is defined by both {owner[sym]} "
             f"and {key}; keeping {owner[sym]}.")

    ordered = sorted(sources, key=lambda k: (k.startswith(f'{EXTERNAL_PREFIX}/'), k))
    vendored = [k for k in ordered if k.startswith(f'{DEP_PREFIX}/')]
    own = [k for k in ordered if not k.startswith(f'{DEP_PREFIX}/')]
    for group in ([k for k in own if k not in shared], [k for k in own if k in shared], vendored):
        for key in group:
            claim(sanitize(sources[key].stem), key)
        for key in group:
            for sym in discovered[key]:
                claim(sym, key)

    if folded:
        print(f"  Folded {len(folded)} duplicate definition(s) of "
              f"{len(set(folded))} vague-linkage symbol(s).")
    return owner


#: An address in a symbol name, as a disassembler writes it: `FUN_001288e8`.
#: Exactly eight digits are taken, so a mangled `_Z12FUN_001288e8b` works too.
_NAME_ADDR = re.compile(r'_([0-9A-Fa-f]{8})')


def named_addresses(name: str) -> set[int]:
    """Every address an auto-generated name could have been made from."""
    return {int(digits, 16) for digits in _NAME_ADDR.findall(name)}


def _suggest_renames(clashes: list[list[Symbol]]) -> list[str]:
    """What to do when a version names a function after shared source's
    `FUN_001288e8` while its own unidentified function there has that name."""
    lines = []
    for group in clashes:
        home = [s for s in group if s.addr in named_addresses(s.name)]
        moved = [s for s in group if s not in home and named_addresses(s.name)]
        if home and moved:
            lines.append(f"    {home[0].name}: if the one at {moved[0].addr:08x} is the shared "
                         f"source's, rename the unidentified one at {home[0].addr:08x}")
    return ["  Auto-generated names used for a function at another address:",
            *lines[:10]] if lines else []


def _check_unique_names(sym_path: Path, symbols: list[Symbol], in_version: bool) -> None:
    """Reject a symbol CSV that names two symbols the same.

    A name is a symbol's identity throughout the pipeline: it becomes the split
    object's filename and the symbol written inside it. Duplicates are quietly
    destructive -- each one overwrites the last during the split, so the
    original bytes of every symbol but the final one go missing -- and then the
    link is handed the same object once per occurrence and fails with a
    `multiple definition` naming one file on both sides.

    Names are compared after `sanitize`, which is what actually reaches the
    filesystem: two names that differ only in characters sanitize rewrites
    would collide just as destructively.
    """
    groups: dict[str, list[Symbol]] = {}
    for sym in symbols:
        groups.setdefault(sanitize(sym.name), []).append(sym)
    clashes = sorted((g for g in groups.values() if len(g) > 1),
                     key=len, reverse=True)
    if not clashes:
        return

    total = sum(len(g) for g in clashes)
    lines = [
        (f"Duplicate symbol names in {sym_path.name}: "
         f"{total:,} symbols share {len(clashes):,} names."),
        "  A name is a symbol's identity here: it becomes the split object's",
        "  filename and the symbol inside it. Duplicates overwrite each other",
        "  during the split -- losing the original bytes of all but the last --",
        "  and then hand ld the same object once per occurrence.",
    ]
    for group in clashes[:10]:
        names = sorted({s.name for s in group})
        shown = names[0] if len(names) == 1 else f"{names[0]} (+{len(names) - 1} more)"
        addrs = ", ".join(f"{s.addr:08x}" for s in group[:2])
        lines.append(f"    {len(group):6,}x  {shown}   (e.g. {addrs})")
    if len(clashes) > 10:
        lines.append(f"    ... and {len(clashes) - 10:,} more")
    if in_version:
        lines += _suggest_renames(clashes)
    lines += [
        "  Fix this in the export. Give them the names the compiler emits --",
        "  RTTI vtables and typeinfo mangle as _ZTV<class> / _ZTI<class> -- or",
        "  leave labels that cannot be named uniquely out of the CSV entirely:",
        "  the pipeline already covers unnamed regions by address.",
    ]
    raise PipelineError('\n'.join(lines))


def _apply_exheader_segments(sym_path: Path, symbols: list[Symbol],
                             binary: CTRBinary) -> None:
    """Take each symbol's segment from where the exheader says it lies.

    The CSV's Segment column is a label someone chose, while the exheader is
    the binary's real layout, and the in-situ rebuild depends on the two agreeing:
    the split names each object's section after its segment, and linker.ld
    gathers every .rodata input before every .data one. A .data label inside
    the read-only pages therefore moves that object after all the .rodata
    ones and shifts every byte that follows -- a failed verify, not an error.

    Progress is unaffected either way: decompiled data pairs in whichever
    section the compiler put it (`_route_data` in objdiff.py). Disagreements
    are reported so the CSV can be corrected at its source.
    """
    end = binary.base_addr + len(binary.data)
    changed = []
    for sym in symbols:
        if not binary.base_addr <= sym.addr < end:
            continue  # zero-initialised: no bytes, nothing to place
        real = binary.exheader.segment_of(sym.addr)
        # A .bss address still inside the file is page padding after .data;
        # writing it as .bss (no bytes) would drop those bytes from the relink.
        if real in ('.text', '.rodata', '.data') and real != sym.segment:
            changed.append(f"{sym.name} at {sym.addr:08x}: {sym.segment} -> {real}")
            sym.segment = real
    if changed:
        warn(f"{len(changed)} segment label(s) in {sym_path.name} disagree "
             f"with the exheader; using the exheader:", listing(changed, '    ', 10))


def _find_executable(path: Path) -> Path | None:
    """Locate an executable given its extensionless path.

    Not `with_suffix('.exe')`: every armcc name carries dots, so
    `armcc_4.1_894` would be read as stem `armcc_4` plus extension `.1_894`
    and the check would look for `armcc_4.exe`. The name is extended instead.

    Toolchains are often shipped with both a Windows and an extensionless
    Unix binary side by side, so the platform decides which one wins rather
    than whichever happens to be tested first. That matters most on Linux,
    where the extensionless file is frequently a wrapper running the .exe
    under wibo or wine: picking the .exe there hands subprocess a PE and
    fails with "Exec format error". Every compiler lookup goes through here
    -- an install root's bin/armcc as much as a bare name in tools/ -- so
    one rule covers all three forms config.yaml accepts.
    """
    exe = path.with_name(path.name + '.exe')
    order = (exe, path) if os.name == 'nt' else (path, exe)
    return next((p for p in order if p.is_file()), None)


def _install_cc(cc_name: str, install: Path, flags: list[str]) -> Path:
    """The armcc inside an install root; appends its include/ to `flags`."""
    cc = _find_executable(install / 'bin' / 'armcc')
    if cc is None:
        raise PipelineError(
            f"Compiler '{cc_name}': no armcc executable found under "
            f"{install.resolve() / 'bin'}")
    include = install / 'include'
    if include.is_dir():
        flags.append(f'-I{include.as_posix()}')
    return cc


def _check_dirs(working_dir: Path, orig_dir: Path, tool_dir: Path,
                sym_dir: Path, in_version: bool):
    """Fail with one message listing every required input that is missing."""
    missing = []
    if not orig_dir.exists():
        missing.append('directory "orig"')
    if not tool_dir.exists():
        missing.append('directory "tools"')
    else:
        if not (tool_dir / 'ld').exists() and not (tool_dir / 'ld.exe').exists():
            missing.append('tool "ld"')
        if not (tool_dir / 'objcopy').exists() and not (tool_dir / 'objcopy.exe').exists():
            missing.append('tool "objcopy"')
    if not sym_dir.exists():
        missing.append('directory "symbols"')
    # A version may leave every setting to the shared configuration.
    if not in_version and config_file(working_dir) is None:
        missing.append(f'compiler configuration "{CONFIG_FILE}"')
    if missing:
        msg = f"Pipeline incomplete for {working_dir}!"
        msg += "".join(f"\n  Missing {m}" for m in missing)
        raise PipelineError(msg)


def _gather_binaries(path: Path, module: str | None = None
                     ) -> tuple[ExHeader | None, dict[str, CTRBinary]]:
    """Load the exheader, code.bin and every CRO found under orig/."""
    binaries = {}
    exh = None
    code_path = None
    for f in path.rglob('*'):
        if not f.is_file():
            continue
        lower = f.name.lower()
        if 'header' in lower:
            exh = ExHeader.from_reader(BinaryReader.from_path(f))
        if module and module not in f.name:
            continue
        if '.cro' in f.name:
            cro = CRO.from_reader(BinaryReader.from_path(f))
            binaries[f.name] = CTRBinary(f.name, cro)
        if 'code' in lower and '.cro' not in f.name:
            code_path = f
    if code_path:
        binaries[code_path.name] = CTRBinary(code_path.name, code_path.read_bytes(), exh)
    return exh, binaries


def _load_symbols(sym_dir: Path, binaries: dict[str, CTRBinary], single_binary: str | None,
                  in_version: bool) -> tuple[dict[str, list[Symbol]], dict[str, list[Symbol]]]:
    """`(symbols, markers)` per binary from `symbols/`, addresses made relative."""
    symbols: dict[str, list[Symbol]] = {}
    markers: dict[str, list[Symbol]] = {}
    for f in sym_dir.iterdir():
        if not f.is_file():
            continue
        if single_binary and single_binary not in f.name:
            continue
        symbols[f.stem], markers[f.stem] = load_symbol_file(f, binaries.get(f.stem), in_version)
    return symbols, markers


def load_symbol_file(path: Path, binary: CTRBinary | None,
                     in_version: bool = False) -> tuple[list[Symbol], list[Symbol]]:
    """`(symbols, markers)` of one CSV, addresses made relative to its binary."""
    sym_list = _gather_symbols(path)
    marks = [s for s in sym_list if is_marker(s.name)]
    sym_list = [s for s in sym_list if not is_marker(s.name)]
    # Before the addresses go relative, so the reports quote the same
    # addresses the CSV does.
    _check_unique_names(path, sym_list, in_version)
    if binary is not None:
        if binary.exheader:
            _apply_exheader_segments(path, sym_list, binary)
        for sym in sym_list + marks:
            sym.addr -= binary.base_addr
    return sym_list, marks


def _check_symbol_files(working_dir: Path, binaries: dict[str, CTRBinary],
                        symbols: dict[str, list[Symbol]]):
    """Fail if a binary has no symbol CSV.

    Without one the whole binary is a single unnamed gap, taken for code: the
    report then has no data at all, which objdiff-cli calls 100% matched.
    """
    missing = sorted(name for name in binaries if name not in symbols)
    if missing:
        raise PipelineError(
            f"No symbol CSV for {len(missing)} of {len(binaries)} binaries in "
            f"{working_dir / ORIG_DIR}. Missing:"
            + ''.join(f"\n  {SYMBOLS_DIR}/{name}.csv" for name in missing))


def is_marker(name: str) -> bool:
    """Whether a CSV row is a mapping row rather than a symbol.

    A row named `$a`, `$t` or `$d` -- as ELF names its mapping symbols --
    marks where ARM code, Thumb code or data begins, typically a literal pool
    in the middle of a function and the code after it. It runs until the next
    marker or the end of the symbol it sits in; its Size is only a cross-check.
    """
    return name in ('$a', '$t', '$d')


def _gather_symbols(sym_path: Path) -> list[Symbol]:
    """Parse a symbol CSV, skipping rows that do not parse."""
    symbols = []
    reader = csv.DictReader(sym_path.read_text().splitlines())
    for line in reader:
        with contextlib.suppress(ValueError, KeyError):
            symbols.append(Symbol(
                int(line["Location"], 16), line["Name"],
                line["Mode"], int(line["Size"], 16), line["Segment"],
                # Optional: older CSV exports have no Namespace column.
                (line.get("Namespace") or '').strip()
            ))
    return symbols


def _add_dep_sources(sources: dict[str, list[Path]], settings: Settings, binaries: dict,
                     module: str | None = None):
    """Add each binary's declared dependencies to its source list, in place.

    A dependency serving several binaries is compiled once per binary, as each
    binary has its own symbol CSV and its own objects under build/<binary>/.
    """
    for bin_name in binaries:
        if module and bin_name != module:
            continue
        for dep in settings.binary_deps(bin_name):
            ignored = set()
            for pat in dep.cc_entry.get('ignored', []):
                ignored.update(f for f in dep.rel_files() if fnmatch.fnmatch(f, pat))
            files = [dep.root / f for f in dep.rel_files() if f not in ignored]
            sources.setdefault(bin_name, []).extend(files)
