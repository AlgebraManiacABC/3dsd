"""Running a command on every version of a game, and comparing the results.

Each version is loaded, built and reported on by itself, exactly as a single
project is (config.py). This module picks the versions a command applies to,
carries on past one that fails, and makes the checks that need more than one
version: the summary, auto-generated names in shared source, source folders
nothing uses, and symbols that match in only some versions.
"""

import json
import sys
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .config import ProjectConfig, named_addresses
from .layout import Project, find_project, has_originals
from .objdiff import format_table, measure_row, supports_color
from .settings import SOURCE_DIR, SOURCE_SUFFIXES
from .util import PipelineError, listing, sanitize, use_color, warn


@dataclass
class Selection:
    """The versions a command applies to: the one asked for, or every one."""
    project: Project
    versions: list[str]
    every: bool
    #: What became of each version, once `run_each` has run.
    done: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    unused: list[str] = field(default_factory=list)


def select(path: Path, version: str | None) -> Selection | None:
    """The versions `path` and `--version` name; None if it is a single project.

    A path inside `versions/<id>/` selects that version.
    """
    project = find_project(path)
    if project is None or not project.multi:
        if version is not None:
            raise PipelineError(f"--version {version}: {path} is not in a multi-version "
                                f"project (a config.yaml beside a versions/ folder).")
        return None
    if not path.exists():
        raise PipelineError(f"{path} does not exist.")
    return select_versions(project, {project.version} - {None}, version)


def select_versions(project: Project, inside: set[str], version: str | None) -> Selection:
    """Settle on one version, or every one, given those the paths lie `inside`."""
    named = inside | ({version} if version is not None else set())
    if len(inside) > 1:
        raise PipelineError(f"The paths are in different versions ({', '.join(sorted(inside))}); "
                            f"build them one version at a time.")
    if len(named) > 1:
        raise PipelineError(f"The path is in version {next(iter(inside))}, but --version "
                            f"asks for {version}.")
    versions = project.versions()
    if named and not named <= set(versions):
        raise PipelineError(f"No version {next(iter(named))} in {project.root / 'versions'}. "
                            f"It has: {', '.join(versions) or 'none'}.")
    return Selection(project, sorted(named) or versions, not named)


def run_each(selection: Selection, action: Callable[[Path], bool | None],
             needs_originals: bool = True) -> bool:
    """Run `action` on each selected version's folder; True if none failed.

    For one version this is just the call. For every version, those without
    originals are skipped and a failure does not stop the rest; both are kept
    in `selection` for `print_outcome`. An action returning None had nothing
    to do for that version.
    """
    if not selection.every:
        return action(selection.project.version_dir(selection.versions[0])) is not False
    for version in selection.versions:
        folder = selection.project.version_dir(version)
        if needs_originals and not has_originals(folder):
            selection.skipped.append(version)
            continue
        print(f"##### {version} #####", flush=True)
        try:
            result = action(folder)
        except PipelineError as e:
            print(f"Error: {version}: {e}", file=sys.stderr, flush=True)
            result = False
        except Exception:  # noqa: BLE001  # pylint: disable=broad-exception-caught
            # A bug, not a problem with the project; the other versions still run.
            print(f"Error: {version}:", file=sys.stderr)
            traceback.print_exc()
            result = False
        outcome = (selection.unused if result is None
                   else selection.done if result else selection.failed)
        outcome.append(version)
    if not (selection.done or selection.failed or selection.unused):
        raise PipelineError(
            f"Nothing to do: no version in {selection.project.root / 'versions'} "
            f"has its originals in orig/.")
    return not selection.failed


def print_outcome(selection: Selection):
    """List the versions skipped and failed."""
    if selection.skipped:
        print(f"  Skipped, no originals in orig/: {', '.join(selection.skipped)}")
    if selection.failed:
        print(f"  Failed: {', '.join(selection.failed)}")
    sys.stdout.flush()


def print_summary(selection: Selection):
    """One progress row per version, from the report each has just saved."""
    rows = []
    for version in selection.done:
        report = _read_report(selection, version)
        if report is not None:
            sections = [s for u in report.get('units', []) for s in u.get('sections', [])]
            rows.append(measure_row(report.get('measures', {}), version, sections))
    print("=== Versions ===")
    if rows:
        print(format_table(rows, color=supports_color() or use_color(), first='Version'))
    print_outcome(selection)


def _read_report(selection: Selection, version: str) -> dict | None:
    path = selection.project.version_dir(version) / 'out' / 'report.json'
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def survey(selection: Selection, configs: dict[str, ProjectConfig]) -> dict[str, ProjectConfig]:
    """`configs`, with every version that was skipped loaded without its originals.

    A version whose settings do not load is left out; asking for it says why.
    """
    found = dict(configs)
    for version in selection.versions:
        if version not in found:
            try:
                found[version] = ProjectConfig.load(
                    selection.project.version_dir(version), survey=True)
            except (PipelineError, OSError):
                continue
    return found


def check_shared(selection: Selection, configs: dict[str, ProjectConfig]):
    """The warnings about shared source that take every version to see."""
    configs = survey(selection, configs)
    _warn_generated_names(configs)
    # A version that did not load may be the one using a folder.
    if len(configs) == len(selection.versions):
        _warn_unused_folders(selection.project.root, configs)


def _shared_symbols(configs: dict[str, ProjectConfig]) -> dict[Path, set[str]]:
    """`{shared source: names it defines}`, from the objects any version compiled."""
    found: dict[Path, set[str]] = {}
    for config in configs.values():
        for path, names in config.shared_symbols():
            found.setdefault(path, set()).update(names)
    return found


class _Names:
    """Where one version's CSVs place each name."""

    def __init__(self, config: ProjectConfig):
        self.addrs: dict[str, dict[str, int]] = {}
        for bin_name, symbols in config.symbols.items():
            binary = config.binaries.get(bin_name)
            base = binary.base_addr if binary else 0
            self.addrs[bin_name] = {sanitize(s.name): s.addr + base for s in symbols}

    def is_where_it_says(self, bin_name: str, name: str) -> bool:
        """Whether a name made from an address is the symbol at that address.

        `<name>@<module>` is a stub that calls into another module, so it is
        the function there, not the stub, that the address is about.
        """
        if name not in self.addrs.get(bin_name, {}):
            return False
        target, _, module = name.partition('@')
        if module:
            bin_name = next((b for b in self.addrs if module in (b, Path(b).stem)), '')
        return self.addrs.get(bin_name, {}).get(target) in named_addresses(target)


def _warn_generated_names(configs: dict[str, ProjectConfig]):
    """Warn of shared source for `FUN_001288e8` where versions each have their own.

    Two versions with that name at that address probably have two different
    functions there, and the shared source is measured against both. It may
    also not have moved, so this is only a warning.
    """
    generated = {path: names for path, all_names in _shared_symbols(configs).items()
                 if (names := {n for n in all_names if named_addresses(n)})}
    if not generated:
        return
    holders: dict[tuple[str, Path], set[str]] = {}
    for version, config in configs.items():
        index = _Names(config)
        for bin_name, sources in config.sources.items():
            for path in sources:
                for name in generated.get(path, ()):
                    if index.is_where_it_says(bin_name, name):
                        holders.setdefault((name, path), set()).add(version)
    root = next(iter(configs.values())).shared_dir
    clashes = [f"{name} ({path.relative_to(root).as_posix()}): {', '.join(sorted(versions))}"
               for (name, path), versions in sorted(holders.items()) if len(versions) > 1]
    if clashes:
        warn(f"{len(clashes):,} auto-generated name(s) in shared source are at the address in "
             f"the name in several versions, so they may be different functions. Keep each in "
             f"its version's own src/ until it is identified:", listing(clashes, '    ', 20))


def _warn_unused_folders(root: Path, configs: dict[str, ProjectConfig]):
    """Warn of folders of source that belong to no binary and none claims."""
    def binaries(config: ProjectConfig) -> set[str]:
        return set(config.binaries) | set(config.symbols)

    used = {p for c in configs.values() for files in c.sources.values() for p in files}
    trees = [(root / SOURCE_DIR, set().union(*(binaries(c) for c in configs.values())))]
    trees += [(c.working_dir / SOURCE_DIR, binaries(c)) for c in configs.values()]
    unused: list[str] = []

    def visit(folder: Path):
        files = {p for p in folder.rglob('*') if p.suffix in SOURCE_SUFFIXES}
        if not files:
            return
        if not files & used:
            unused.append(folder.relative_to(root).as_posix())
            return
        for sub in sorted(folder.iterdir()):
            if sub.is_dir():
                visit(sub)

    for src, names in trees:
        if src.is_dir():
            for folder in sorted(src.iterdir()):
                if folder.is_dir() and folder.name not in names:
                    visit(folder)
    if unused:
        warn(f"{len(unused):,} source folder(s) are named after no binary and claimed by no "
             f"`external:` list, so nothing compiles them:", listing(unused, '    ', 20))


def print_differences(selection: Selection, configs: dict[str, ProjectConfig]):
    """List the shared symbols that match in one version but not in another."""
    shared = {n for names in _shared_symbols(configs).values() for n in names}
    matches: dict[str, dict[str, float]] = {}
    for version in selection.done:
        for unit in (_read_report(selection, version) or {}).get('units', []):
            for name, percent in _measured(unit):
                if sanitize(name) in shared:
                    seen = matches.setdefault(name, {})
                    seen[version] = min(percent, seen.get(version, 100.0))
    differing = {name: seen for name, seen in sorted(matches.items())
                 if min(seen.values()) < 100.0 <= max(seen.values())}
    print("=== Matching in some versions only ===")
    for name, seen in differing.items():
        print(f"  {name}: " + ', '.join(f'{v} {p:.2f}%' for v, p in seen.items()))
    if not differing:
        print("  None.")


def _measured(unit: dict):
    """`(symbol, match percent)` for each function and data object of a report unit."""
    for item in unit.get('functions', []):
        yield item.get('name', ''), float(item.get('fuzzy_match_percent') or 0.0)
    for item in unit.get('sections', []):
        parent, _, name = item.get('name', '').partition(':')
        if name and parent in ('.rodata', '.data'):
            yield name, float(item.get('fuzzy_match_percent') or 0.0)
