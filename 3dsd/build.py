"""`3dsd build`: split (optionally), generate build.ninja, run ninja, report.

Everything from compiling to objdiff-cli's report is a ninja step, so ninja
skips what is current and times all of it; only printing the report is left.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from .config import ProjectConfig
from .insitu import print_summary as print_in_situ
from .layout import VERSIONS_DIR, Project, find_project
from .ninja import generate_ninja, manifest_is_current
from .objdiff import print_report, supports_color
from .partial import run_partial
from .split import run_split
from .util import PipelineError
from .versions import (
    check_shared,
    print_outcome,
    print_summary,
    run_each,
    select_versions,
)


def _find_ninja() -> str | None:
    """The pip-installed ninja if present, else whatever is on PATH."""
    try:
        from ninja import BIN_DIR  # pylint: disable=import-outside-toplevel  # optional
        return str(Path(BIN_DIR) / 'ninja')
    except ImportError:
        pass
    return shutil.which('ninja')


def run_build(path: Path, jobs: int | None, keep_going: bool,  # pylint: disable=too-many-arguments,too-many-positional-arguments
              targets: list[str] | None, in_situ: bool = False,
              symbol: str | None = None, version: str | None = None) -> bool:
    """Build what `path` names; True if everything built.

    The project directory itself is a full build. A directory or file inside
    a project is a partial one (partial.py): only the sources under it are
    compiled and measured. In a partial build `targets` are more such paths,
    measured together with `path`. `symbol` narrows it to one symbol.

    In a multi-version project either kind of build covers every version,
    unless a path inside one, or `version`, picks it.
    """
    project = find_project(path)
    if project is None:
        raise PipelineError(f"{path} is not in a 3dsd project (no config.yaml beside a "
                            f"symbols/ or {VERSIONS_DIR}/ in it or any directory above).")
    if version is not None and not project.multi:
        raise PipelineError(f"--version {version}: {project.root} is not a multi-version project.")

    if not _is_whole(project, path):
        # Every argument after a path inside the project is another such path:
        # ninja targets mean nothing to a partial build.
        scopes = [path, *(Path(t) for t in targets or [])]
        inside = _check_scopes(project, scopes)
        if in_situ:
            raise PipelineError("--in-situ applies to a full build; "
                                "give the project directory for one.")
        return _build_partial(project, inside, version, [s.resolve() for s in scopes],
                              jobs, symbol)

    if symbol is not None:
        raise PipelineError(f"--symbol needs the file that defines it: "
                            f"build <path/to/source.c> --symbol {symbol}")
    if not project.multi:
        return _run_full(ProjectConfig.load(project.root), jobs, keep_going, targets, in_situ)

    selection = select_versions(project, {project.version} - {None}, version)
    configs: dict[str, ProjectConfig] = {}

    def build_one(folder: Path) -> bool:
        config = configs[folder.name] = ProjectConfig.load(folder)
        return _run_full(config, jobs, keep_going, targets, in_situ)

    ok = run_each(selection, build_one)
    if selection.every:
        check_shared(selection, configs)
        if not targets or 'progress' in targets:
            print_summary(selection)
        else:
            print_outcome(selection)
    return ok


def _is_whole(project: Project, path: Path) -> bool:
    """Whether a path names a whole project, or a whole version of one."""
    path = path.resolve()
    if path == project.root:
        return True
    return project.multi and (path == project.root / VERSIONS_DIR
                              or (path.parent == project.root / VERSIONS_DIR
                                  and path.is_dir()))


def _check_scopes(project: Project, scopes: list[Path]) -> set[str]:
    """Check a partial build's paths; returns the versions they are inside."""
    inside = set()
    for scope in scopes:
        if not scope.exists():
            raise PipelineError(f"{scope} does not exist.")
        found = find_project(scope)
        if found is None or found.root != project.root or _is_whole(project, scope):
            raise PipelineError(f"{scope} is not a directory or file inside {project.root}; "
                                f"a partial build takes only paths within the project.")
        if found.version is not None:
            inside.add(found.version)
    return inside


def _build_partial(project: Project, inside: set[str], version: str | None,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                   scopes: list[Path], jobs: int | None, symbol: str | None) -> bool:
    """A partial build, in every version that uses the sources."""
    if not project.multi:
        return bool(run_partial(project.root, scopes, jobs, symbol))
    selection = select_versions(project, inside, version)
    ok = run_each(selection, lambda folder: run_partial(folder, scopes, jobs, symbol,
                                                        optional=selection.every))
    if selection.every:
        print_outcome(selection)
        if not (selection.done or selection.failed):
            raise PipelineError("No version uses " + ', '.join(map(str, scopes))
                                + (f" for {symbol}." if symbol else "."))
    return ok


def _run_full(config: ProjectConfig, jobs: int | None, keep_going: bool,
              targets: list[str] | None, in_situ: bool) -> bool:
    """Run the whole pipeline once; True if ninja succeeded."""
    # The split exists only to feed the in-situ rebuild: the objdiff target is cut
    # from the original binary directly, so a progress build never reads it.
    if in_situ:
        _print("=== Split ===")
        run_split(config, progress=True)

    # Ninja keeps build.ninja current as the settings change (ninja.py); it
    # is written here only when ninja could not know it is out of date.
    if not manifest_is_current(config, in_situ):
        _print("=== Ninja ===")
        generate_ninja(config, in_situ)

    ninja_bin = _find_ninja()
    if not ninja_bin:
        _print("Error: ninja not found. Install it via pip (pip install ninja) "
               "or your system package manager.")
        return False

    _print("=== Build ===")
    cmd = [ninja_bin, '-C', str(config.working_dir)]
    if jobs is not None:
        cmd += ['-j', str(jobs)]
    if keep_going:
        cmd += ['-k', '0']

    # build.ninja depends only on the settings, so when one has changed
    # ninja regenerates it -- no compiling -- and restarts before any other
    # step. One run covers both.
    if run_ninja([*cmd, *(targets or [])], quiet=True) != 0:
        # The report is a ninja step after every compile and link, so a
        # failure leaves it as the last successful build wrote it.
        what = f"Build of {config.version}" if config.version else "Build"
        _print(f"{what} failed; objdiff.json and progress were not updated.")
        return False

    # Built by default, or when asked for as `progress`.
    report = config.out_dir / 'report.json'
    if not targets or 'progress' in targets:
        _print("=== Progress ===")
        if report.exists():
            print_report(report)
        else:
            _print("  No report: see the REPORT step above.")
    if in_situ and not targets:
        _print("=== In-situ ===")
        print_in_situ(config)

    return True


_STATUS = re.compile(r'^\[\d+/\d+\] ')
_ANSI = re.compile(r'\x1b\[[0-9;]*m')
#: A compile's one-line warning tally (compiler.summarize), colour or not.
_WARN_TALLY = re.compile(r'^(?:\x1b\[[0-9;]*m)?\S.*: \d+ warnings?(?:\x1b\[0m)?$')


#: Lines `quiet` drops: ninja's own chatter, which says nothing about the build.
_CHATTER = re.compile(r'^ninja: (Entering directory|no work to do)')


def run_ninja(cmd: list[str], quiet: bool = False) -> int:
    """Run ninja, folding each compile's warning tally into its status line.

    Ninja prints a job's status line and then whatever the job printed, so a
    compile with warnings took two lines -- and before the tally, dozens. Its
    output is read through a pipe instead, and a status line followed by a
    tally becomes one: `[12/3562] src/code.bin/foo.c: 2 warnings`. Anything
    else a job prints, errors above all, follows its status line as usual.

    On a terminal, a status line nothing follows is overwritten by the next,
    as ninja itself does; elsewhere (a CI log) every line is kept. `quiet`
    drops ninja's "Entering directory" and "no work to do" lines.
    """
    tty = supports_color()
    env = dict(os.environ)
    if tty:
        env['CLICOLOR_FORCE'] = '1'  # ninja strips colour from a pipe otherwise
    width = shutil.get_terminal_size().columns - 1
    pending = None   # a status line not yet ended
    live = False     # the cursor sits at the end of a provisional status line
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                          text=True, errors='replace', bufsize=1) as proc:
        for raw in proc.stdout:
            line = raw.rstrip('\n')
            if quiet and _CHATTER.match(line):
                continue
            if _STATUS.match(_ANSI.sub('', line)):
                if pending is not None and not tty:
                    _emit(pending, live)
                pending = line
                if tty:
                    sys.stdout.write('\r\x1b[K' + _ANSI.sub('', line)[:width])
                    sys.stdout.flush()
                    live = True
                continue
            if pending is not None and _WARN_TALLY.match(line):
                step = _STATUS.match(_ANSI.sub('', pending)).group(0)
                _emit(step + line, live)
                pending, live = None, False
                continue
            if pending is not None:
                _emit(pending, live)
                pending, live = None, False
            _emit(line, live)
            live = False
        if pending is not None:
            _emit(pending, live)
    return proc.returncode


def _emit(line: str, live: bool):
    """Print a finished line, over the provisional status line if there is one."""
    sys.stdout.write(('\r\x1b[K' if live else '') + line + '\n')
    sys.stdout.flush()


def _print(msg: str):
    print(msg, flush=True)
