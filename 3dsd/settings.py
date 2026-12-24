"""The configuration files, and which source files they select.

`Settings` holds what config.yaml says: one file for a single project, a
version's own laid over the shared one in a multi-version project.
`SourceTree` lists the source files under src/ in the same way.
"""

import fnmatch
import re
import subprocess
from pathlib import Path

import yaml

from .layout import config_file
from .util import PipelineError

SOURCE_DIR = 'src'

# Referenced dependencies live at deps/<name>, and their sources are keyed
# under this prefix so they cannot collide with a path under src/<binary>/.
DEPS_DIR = 'deps'
DEP_PREFIX = '_deps'

# Files a binary claims with `external:` are keyed under this one, by their
# path below src/, so they cannot collide with the binary's own.
EXTERNAL_PREFIX = '_external'

SOURCE_SUFFIXES = {'.c', '.cpp', '.s', '.S'}


class Dependency:
    """An external source tree referenced by the project, rooted at deps/<name>.

    Nothing is assumed about the repository behind it -- no manifest, no
    layout convention, no scanning. Which directories hold sources, which hold
    headers, and how each file is compiled are all declared by the consuming
    project in config.yaml, which is what allows an arbitrary upstream repo to be
    used unmodified.
    """

    def __init__(self, name: str, root: Path, source_dirs: list[str],
                 include_dirs: list[str], cc_entry: dict):
        self.name = name
        self.root = root
        self.source_dirs = source_dirs
        self.include_dirs = include_dirs
        self.cc_entry = cc_entry
        self.revision: str | None = None

    def src_key(self, path: Path) -> str:
        """Key a file as `_deps/<name>/<path below the dependency root>`."""
        return f'{DEP_PREFIX}/{self.name}/{path.relative_to(self.root).as_posix()}'

    def rel_files(self) -> list[str]:
        """Every compilable file under the declared source directories."""
        found = []
        for d in self.source_dirs:
            base = self.root / d if d not in ('.', '') else self.root
            if not base.is_dir():
                raise PipelineError(
                    f"Dependency '{self.name}': source directory '{d}' does not "
                    f"exist under {self.root.as_posix()}")
            found += [f.relative_to(self.root).as_posix()
                      for f in base.rglob('*') if f.suffix in SOURCE_SUFFIXES]
        return sorted(set(found))


def _as_list(value) -> list:
    """A setting that is a list, but may be left empty or hold one bare value."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


class Settings:
    """The configuration files that apply to a project.

    One for a single project. For a version, its own (optional) and then the
    shared one: named entries merge with the version's winning, and per-file
    rules are looked up in the version's first (`lookup`).
    """

    def __init__(self, folders: list[Path], layers: list[dict]):
        self.folders = folders
        #: Per file, every entry that is not merged: `default` and the
        #: binaries and source folders. The version's comes first.
        self.layers = layers
        self.presets: dict[str, dict] = {}
        self.compilers: dict[str, Path] = {}
        self.deps: dict[str, Dependency] = {}
        #: `-D` flags for every compile, on top of its own flags.
        self.define_flags: list[str] = []

    @classmethod
    def load(cls, folders: list[Path]) -> "Settings":
        """Read the configuration of each folder; the first takes precedence."""
        settings = cls(folders, [])
        dep_info: dict = {}
        defines: dict[str, str] = {}
        for folder in reversed(folders):
            path = config_file(folder)
            layer = _read_yaml(path) if path else {}
            # Everything merged is popped, so it is never mistaken for a binary.
            for name, install in (layer.pop('compilers', None) or {}).items():
                # A relative install path is relative to the file it is written
                # in, not to wherever the command happened to be run from.
                settings.compilers[name] = folder / install
            settings.presets.update(layer.pop('presets', None) or {})
            dep_info.update(layer.pop('dependencies', None) or {})
            defines.update(_parse_defines(layer.pop('defines', None), path))
            settings.layers.insert(0, layer)
        settings.define_flags = [f'-D{text}' for text in defines.values()]
        settings.deps = _load_deps(dep_info, folders)
        return settings

    def entries(self, name: str) -> list[dict]:
        """What each file says about a binary or source folder, in precedence order."""
        return [layer[name] for layer in self.layers if isinstance(layer.get(name), dict)]

    def patterns(self, name: str, key: str) -> list[str]:
        """A list setting of an entry (`ignored`, `external`), from every file."""
        return [p for entry in self.entries(name) for p in _as_list(entry.get(key))]

    def binary_deps(self, bin_name: str) -> list[Dependency]:
        """The dependencies a binary declares it consumes, in declaration order."""
        names = dict.fromkeys(self.patterns(bin_name, 'dependencies'))
        for n in names:
            if n not in self.deps:
                raise PipelineError(
                    f"Binary '{bin_name}' lists dependency '{n}', which is not "
                    f"declared under config.yaml's `dependencies:` key.")
        return [self.deps[n] for n in names]

    def lookup(self, bin_name: str, src_key: str, dep: Dependency | None) -> dict | None:
        """The `{cc, flags}` for a source: its own rule, or the default.

        A dependency file is configured by the dependency's entry, keyed on
        the path below its root. An external file takes the rules of the
        binary being built, then those of the folder under src/ it is in.
        """
        if dep is not None:
            rules = [(dep.cc_entry, src_key[len(f'{DEP_PREFIX}/{dep.name}/'):])]
        elif src_key.startswith(f'{EXTERNAL_PREFIX}/'):
            path = src_key[len(f'{EXTERNAL_PREFIX}/'):]
            folder, _, below = path.partition('/')
            rules = [(entry, path) for entry in self.entries(bin_name)]
            rules += [(entry, below) for entry in self.entries(folder)]
        else:
            rules = [(entry, src_key) for entry in self.entries(bin_name)]
        for entry, path in rules:
            found = entry.get(path) or entry.get(path.rsplit('/', 1)[-1])
            if found:
                return found
        return next((layer['default'] for layer in self.layers if layer.get('default')), None)

    def expand(self, tree: "SourceTree"):
        """Turn presets and wildcards into per-file rules, in every entry.

        Dependency entries are expanded by the same code as binary entries, so
        a dependency supports `presets:`, `ignored:`, wildcards and per-file
        settings with no separate configuration vocabulary -- the only
        difference is that its paths are relative to the dependency root
        instead of src/<binary>/.
        """
        for layer in self.layers:
            for name, entry in layer.items():
                if name != 'default' and isinstance(entry, dict):
                    _expand_entry(name, entry, self.presets,
                                  lambda n=name: tree.rel_files(n),
                                  lambda n=name: tree.replaced(n))
        for dep in self.deps.values():
            _expand_entry(dep.name, dep.cc_entry, self.presets, dep.rel_files)


def _read_yaml(path: Path) -> dict:
    try:
        settings = yaml.safe_load(path.read_text()) or {}
    except yaml.YAMLError as e:
        raise PipelineError(f"{path} is not valid YAML: {e}") from e
    if not isinstance(settings, dict):
        raise PipelineError(f"{path.name} must be a mapping of settings.")
    return settings


def _parse_defines(value, path: Path | None) -> dict[str, str]:
    """`{name: 'NAME=value'}` for a `defines:` list."""
    out = {}
    for item in _as_list(value):
        m = re.match(r'([A-Za-z_]\w*)(\([^)]*\))?(=|$)', item) if isinstance(item, str) else None
        if not m:
            raise PipelineError(f"{path}: `defines:` is a list of NAME or NAME=value, "
                                f"not {item!r}.")
        out[m.group(1)] = item
    return out


class SourceTree:
    """The source files a project compiles, before its dependencies are added.

    For a version this is its own src/ laid over the shared one: a file at the
    same path below src/ replaces the shared file for every binary using it.
    """

    def __init__(self, settings: Settings, wanted: set[str] | None, module: str | None):
        self.settings = settings
        self.roots = [folder / SOURCE_DIR for folder in settings.folders]
        self.module = module
        #: The binaries to gather for; None takes every folder under src/.
        self.wanted = wanted
        self._replaced: dict[str, set[str]] = {}
        self._rel_files: dict[str, list[str]] = {}
        #: `{binary: {path below src/: file}}` for files claimed by `external:`.
        self.external = self._gather_external()

    def _gather_external(self) -> dict[str, dict[str, Path]]:
        names = {name for layer in self.settings.layers for name in layer
                 if (self.module is None or name == self.module)
                 and (self.wanted is None or name in self.wanted)}
        patterns = {name: found for name in sorted(names)
                    if (found := self.settings.patterns(name, 'external'))}
        if not patterns:
            return {}

        files: dict[str, Path] = {}
        for root in self.roots:
            for p in sorted(root.rglob('*')):
                if p.suffix in SOURCE_SUFFIXES and p.is_file():
                    files.setdefault(p.relative_to(root).as_posix(), p)

        out: dict[str, dict[str, Path]] = {}
        for name, pats in patterns.items():
            ignored = self.settings.patterns(name, 'ignored')
            out[name] = {}
            for pat in pats:
                pat = str(pat).rstrip('/')
                matched = [f for f in files if f == pat or f.startswith(f'{pat}/')
                           or fnmatch.fnmatch(f, pat)]
                if not matched:
                    where = ' or '.join(str(r) for r in self.roots)
                    raise PipelineError(f"{name}: `external:` entry '{pat}' matches no "
                                        f"source file under {where}.")
                out[name].update((f, files[f]) for f in matched
                                 if not any(fnmatch.fnmatch(f, i) for i in ignored))
        return out

    def rel_files(self, name: str) -> list[str]:
        """Every path a rule in entry `name` can match, headers included."""
        if name in self._rel_files:
            return self._rel_files[name]
        found: dict[str, None] = {}
        for root in self.roots:
            d = root / name
            if d.is_dir():
                found.update((f.relative_to(d).as_posix(), None)
                             for f in d.rglob('*') if f.is_file())
        found.update(dict.fromkeys(self.external.get(name, ())))
        self._rel_files[name] = list(found)
        return self._rel_files[name]

    def replaced(self, name: str) -> set[str]:
        """Paths below src/<name>/ that the version and the shared source both have.

        An `ignored:` entry matching one refers to the shared copy, which the
        version's file replaces in any case.
        """
        if len(self.roots) < 2:
            return set()
        if name not in self._replaced:
            own, shared = (root / name for root in self.roots)
            self._replaced[name] = {rel for p in own.rglob('*') if p.is_file()
                                    and (shared / (rel := p.relative_to(own).as_posix())).is_file()}
        return self._replaced[name]

    def sources(self) -> dict[str, list[Path]]:
        """Every compilable, non-ignored file for each binary."""
        names = dict.fromkeys(d.name for root in self.roots if root.exists()
                              for d in root.iterdir() if d.is_dir())
        found = {name: self._own_sources(name) for name in names
                 if self.module in (None, name)
                 and (self.wanted is None or name in self.wanted)}
        for name, files in self.external.items():
            have = found.setdefault(name, [])
            have += [p for p in files.values() if p not in have]
        return found

    def _own_sources(self, name: str) -> list[Path]:
        """The files under src/<name>/, the version's replacing shared ones."""
        patterns = self.settings.patterns(name, 'ignored')
        replaced = self.replaced(name)
        files: dict[str, Path] = {}
        for root in self.roots:
            sub_dir = root / name
            if not sub_dir.is_dir():
                continue
            reserved = [DEP_PREFIX] + ([EXTERNAL_PREFIX] if self.external.get(name) else [])
            for prefix in reserved:
                if (sub_dir / prefix).exists():
                    raise PipelineError(
                        f"{sub_dir.as_posix()}/{prefix} is reserved: sources from "
                        f"outside src/{name}/ are keyed under '{prefix}/'. Rename it.")
            ignored = {p for pat in patterns for p in sub_dir.rglob(pat)}
            for p in sub_dir.rglob('*'):
                key = p.relative_to(sub_dir).as_posix()
                if (p.suffix in SOURCE_SUFFIXES and key not in files
                        and (p not in ignored or key in replaced)):
                    files[key] = p
        return list(files.values())


def _dep_root(name: str, folders: list[Path]) -> Path:
    """The first deps/<name> that holds anything: the version's, then the shared one."""
    found = [f / DEPS_DIR / name for f in folders if (f / DEPS_DIR / name).is_dir()]
    if not found:
        return folders[-1] / DEPS_DIR / name
    return next((root for root in found if _has_content(root)), found[0])


def _has_content(root: Path) -> bool:
    """Whether a directory holds anything but dotfiles.

    A directory kept in git by a lone .gitkeep, with the real contents ignored
    or not yet checked out, is empty for every purpose that matters here.
    """
    return any(not p.name.startswith('.') for p in root.iterdir())


def _load_deps(dep_info: dict | None, folders: list[Path]) -> dict[str, Dependency]:
    """Build the Dependency objects declared under config.yaml's `dependencies:` key."""
    deps: dict[str, Dependency] = {}
    for name, entry in (dep_info or {}).items():
        if not isinstance(entry, dict):
            raise PipelineError(
                f"Dependency '{name}' in config.yaml must be a mapping, not "
                f"{type(entry).__name__}.")

        root = _dep_root(name, folders)
        if not root.is_dir():
            raise PipelineError(
                f"Dependency '{name}' is declared in config.yaml but "
                f"{root.as_posix()} does not exist.\n"
                f"  If it is a git submodule, initialise it:\n"
                f"    git submodule update --init {DEPS_DIR}/{name}")
        if not _has_content(root):
            raise PipelineError(
                f"Dependency '{name}' at {root.as_posix()} is empty -- this is "
                f"usually an uninitialised submodule.\n"
                f"  Populate it with:\n"
                f"    git submodule update --init {DEPS_DIR}/{name}")
        # Flags reach the compile rule comma-joined and are split back on ','
        # (ninja.py / __main__.py), so a comma in an -I path would silently
        # tear the command line in half.
        if ',' in root.as_posix():
            raise PipelineError(
                f"Dependency '{name}': the path {root.as_posix()} contains a "
                f"comma, which cannot be passed through the compile rule's "
                f"flag list. Rename the directory.")

        if 'sources' not in entry:
            raise PipelineError(
                f"Dependency '{name}' must declare `sources:` -- a list of "
                f"directories under {DEPS_DIR}/{name} to compile (use [] for a "
                f"headers-only reference). Nothing is inferred from the "
                f"dependency's own layout.")
        source_dirs = list(entry.pop('sources') or [])
        include_dirs = list(entry.pop('include', None) or [])
        for d in include_dirs:
            if not (root / d).is_dir():
                raise PipelineError(
                    f"Dependency '{name}': include directory '{d}' does not exist "
                    f"under {root.as_posix()}")

        dep = Dependency(name, root, source_dirs, include_dirs, entry)
        dep.revision = _git_revision(root)
        deps[name] = dep
    return deps


def _git_revision(root: Path) -> str | None:
    """Short HEAD of a checkout, or None. Read-only and best-effort."""
    try:
        r = subprocess.run(['git', '-C', str(root), 'rev-parse', '--short', 'HEAD'],
                           capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.strip() or None


# Keys inside a binary or dependency entry that configure the entry itself
# rather than naming a source file.
_ENTRY_KEYWORDS = {'ignored', 'dependencies', 'external'}


def _expand_entry(name: str, entry: dict, preset_defs: dict, files_fn,
                  keep_fn=set):
    """Turn an entry's presets and wildcards into concrete per-file configs.

    `files_fn` is called only when there is something to expand, so an entry
    with no presets or globs never walks the filesystem. Files in `keep_fn()`
    get their settings even if the entry ignores them.
    """
    file_presets = entry.pop('presets', None)
    ignored_patterns = entry.get('ignored')

    wildcard_keys = [
        k for k in entry
        if k not in _ENTRY_KEYWORDS and any(c in k for c in '*?[')
    ]
    if not file_presets and not wildcard_keys:
        return

    src_files = files_fn()

    ignored: set[str] = set()
    if ignored_patterns:
        for pat in ignored_patterns:
            ignored.update(f for f in src_files if fnmatch.fnmatch(f, pat))
        ignored -= keep_fn()

    expansions: list[tuple[str, dict]] = []
    if file_presets:
        for preset_name, file_list in file_presets.items():
            preset = preset_defs.get(preset_name)
            if not preset:
                raise PipelineError(f"Preset '{preset_name}' in '{name}' not defined!")
            for pattern in file_list:
                expansions.append((pattern, preset))
    for pattern in wildcard_keys:
        expansions.append((pattern, entry.pop(pattern)))

    for pattern, config in expansions:
        is_glob = any(c in pattern for c in '*?[')
        if is_glob:
            for match in src_files:
                # Keyed on the path relative to the entry's root, so two
                # same-named files in different folders stay distinct.
                if (fnmatch.fnmatch(match, pattern) and match not in ignored
                        and match not in entry):
                    entry[match] = config
        elif pattern not in entry and pattern not in ignored:
            entry[pattern] = config
