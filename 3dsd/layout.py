"""Where a project's files are: single projects, and several versions of a game.

A single project is a folder with a configuration file beside `symbols/`. A
multi-version project is a folder with a configuration file and `versions/`;
each folder in `versions/` is one version, with its own `orig/` and `symbols/`
and its own generated files. Nothing else declares it, and no version ranks
above another.
"""

from dataclasses import dataclass
from pathlib import Path

from .util import PipelineError

CONFIG_FILE = 'config.yaml'
#: The configuration file's old name, still accepted.
OLD_CONFIG_FILE = 'cc.yaml'

ORIG_DIR = 'orig'
SYMBOLS_DIR = 'symbols'
#: Optional: references the binaries' own tables do not give (references.py).
RELOCS_DIR = 'relocs'
VERSIONS_DIR = 'versions'


def config_file(folder: Path) -> Path | None:
    """The configuration file in `folder`, under either name, if it has one."""
    found = [folder / name for name in (CONFIG_FILE, OLD_CONFIG_FILE)
             if (folder / name).is_file()]
    if len(found) > 1:
        raise PipelineError(f"{folder} has both a {CONFIG_FILE} and a {OLD_CONFIG_FILE}. "
                            f"They are the same file under its new and old names; keep one.")
    return found[0] if found else None


def is_single_root(folder: Path) -> bool:
    """Whether `folder` is a project of its own: a configuration beside symbols/."""
    return config_file(folder) is not None and (folder / SYMBOLS_DIR).is_dir()


def is_multi_root(folder: Path) -> bool:
    """Whether `folder` is a multi-version project: a configuration beside versions/.

    A `cc.yaml` with a `symbols/` of its own has always been a single project,
    so it stays one whatever `versions/` next to it holds.
    """
    if not (folder / VERSIONS_DIR).is_dir():
        return False
    config = config_file(folder)
    return config is not None and (config.name == CONFIG_FILE
                                   or not (folder / SYMBOLS_DIR).is_dir())


def shared_root(folder: Path) -> Path | None:
    """The multi-version project `folder` is a version of, if it is one."""
    root = folder.parent.parent
    return root if folder.parent.name == VERSIONS_DIR and is_multi_root(root) else None


def has_originals(version_dir: Path) -> bool:
    """Whether a version's `orig/` holds anything; dotfiles (.gitkeep) do not count."""
    orig = version_dir / ORIG_DIR
    return orig.is_dir() and any(f.is_file() and not f.name.startswith('.')
                                 for f in orig.rglob('*'))


@dataclass(frozen=True)
class Project:
    """A project found from a path, and the version of it the path lies in."""
    root: Path
    multi: bool = False
    version: str | None = None

    def versions(self) -> list[str]:
        """The name of every version, sorted."""
        return sorted(d.name for d in (self.root / VERSIONS_DIR).iterdir()
                      if d.is_dir() and not d.name.startswith('.'))

    def version_dir(self, version: str) -> Path:
        return self.root / VERSIONS_DIR / version


def find_project(path: Path) -> Project | None:
    """The project `path` is or lies in: itself, or the nearest one above it."""
    path = path.resolve()
    start = path if path.is_dir() else path.parent
    for folder in (start, *start.parents):
        if is_multi_root(folder):
            inside = start.relative_to(folder).parts
            version = inside[1] if len(inside) > 1 and inside[0] == VERSIONS_DIR else None
            return Project(folder, True, version)
        # A version with a configuration of its own looks like a single project.
        if is_single_root(folder) and shared_root(folder) is None:
            return Project(folder)
    return None
