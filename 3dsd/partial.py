"""`3dsd build <dir or file>`: compile and measure part of a project.

A full build compiles every source, links every object into the objdiff
base, cuts a target from every symbol and reports on all of it. When one
file is being worked on, nearly all of that is beside the point, and the
warnings that matter are lost among thousands of others. A partial build:

* compiles only the sources under the given directory, or the given file,
  showing everything the compiler says about each;
* links just those objects into a base of their own (`out/partial/`), split
  as the full base is (datasplit.py);
* cuts a target in which only the symbols those sources define are measured
  -- every other byte stays where it is, so addresses and relocations still
  resolve, but nothing outside the scope counts (`objdiff._apply_scope`);
* reports on that alone, symbol by symbol.

Several paths can be given at once; the sources under any of them are
built and measured together. `--symbol` narrows the measurement to one
symbol of them.

Nothing outside `out/partial/` is touched: build.ninja, the project's own
objdiff.json, base and target, and the full report all stay as the last
full build left them.
"""

import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .compiler import compile_capture, describe, discover_symbols
from .config import ProjectConfig
from .objdiff import build_target, link_base, report_progress, write_objdiff_json
from .overlap import yield_to_version
from .util import PipelineError, posix, sanitize

PARTIAL_DIR = 'partial'


def run_partial(root: Path, scopes: list[Path],  # pylint: disable=too-many-locals
                jobs: int | None, symbol: str | None, optional: bool = False) -> bool | None:
    """Compile, link, cut and report on the sources under any of `scopes`.

    With `optional`, returns None when the project uses none of them or does
    not define `symbol`, instead of failing: one version of several may not.
    """
    config = ProjectConfig.load(root)
    selected = [(bin_name, src) for bin_name, sources in config.sources.items()
                for src in sources if any(_within(src, scope) for scope in scopes)]
    if not selected:
        message = "No compilable source under " + ", ".join(map(str, scopes))
        if config.version:
            message += f" is used by version {config.version}"
        if optional:
            _print(f"  {message}.")
            return None
        raise PipelineError(message + ".")

    _print(f"=== Compile ({len(selected)} file{'s' if len(selected) != 1 else ''}) ===")
    objects, failed = _compile(config, selected, jobs)
    # A failed compile fails the build, as in a full one. Measuring what did
    # compile would drop the failed file's symbols from the totals, and the
    # report would show a smaller denominator as if it were the real one.
    if failed:
        what = f"Build of {config.version}" if config.version else "Build"
        _print(f"{what} failed: {failed} file{'s' if failed != 1 else ''} did not compile; "
               f"no progress reported.")
        return False

    out_dir = config.out_dir / PARTIAL_DIR
    units = []
    for bin_name, objs in objects.items():
        if not objs:
            continue
        defined: dict[str, str] = {}
        for obj, _ in objs:
            defined.update({name: info.segment
                            for name, info in discover_symbols(obj).items()})
        scope_names = set(defined)
        if symbol is not None:
            if symbol not in defined:
                message = _missing_symbol(symbol, scopes, sorted(defined))
                if optional:
                    _print(f"  {message}")
                    return None
                raise PipelineError(message)
            scope_names = {symbol}
        decompiled = {sanitize(n): seg for n, seg in defined.items() if seg != '.text'}

        _print(f"=== Link ({bin_name}) ===")
        linked = yield_to_version(config, objs, out_dir / f'{bin_name}.weak')
        rsp = out_dir / f'{bin_name}.rsp'
        rsp.parent.mkdir(parents=True, exist_ok=True)
        rsp.write_text('\n'.join(f'"{posix(o)}"' for o in linked) + '\n')
        base = out_dir / 'base' / bin_name
        if link_base(config.ld_path(), base, rsp) != 0:
            _print(f"  The base link for {bin_name} failed; nothing to compare.")
            continue

        target = out_dir / 'target' / bin_name
        build_target(config, bin_name, base, target, decompiled, scope_names)
        units.append((bin_name, posix(target.relative_to(out_dir)),
                      posix(base.relative_to(out_dir))))

    if not units:
        return False
    write_objdiff_json(out_dir / 'objdiff.json', units)

    _print("=== Progress ===")
    report_progress(config, project_dir=out_dir, detail=True)
    return True


def _within(path: Path, scope: Path) -> bool:
    path = path.resolve()
    return path == scope or scope in path.parents


def _compile(config: ProjectConfig, selected: list[tuple[str, Path]],
             jobs: int | None) -> tuple[dict[str, list[tuple[Path, Path]]], int]:
    """Compile each selected source, printing all the compiler said about it.

    Returns `{binary: [(object, source)]}` for those that compiled, and how many failed;
    a failed compile leaves no object.
    """
    def one(bin_name: str, src: Path):
        key = config.src_key(bin_name, src)
        cc_path, flags = config.get_cc(bin_name, key)
        obj = config.obj_path(bin_name, key)
        rel = Path(config.rel(src.resolve()))
        flags = [*flags, *config.settings.define_flags]
        returncode, text = compile_capture(rel, obj, cc_path, flags, config.working_dir)
        return bin_name, (obj, src), returncode, describe(rel, text, returncode)

    objects: dict[str, list[tuple[Path, Path]]] = {}
    failed = 0
    workers = jobs or min(32, (os.cpu_count() or 4) * 2)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for bin_name, obj, returncode, report in pool.map(lambda job: one(*job), selected):
            _print(report)
            objects.setdefault(bin_name, [])
            if returncode == 0:
                objects[bin_name].append(obj)
            else:
                failed += 1
    return objects, failed


def _missing_symbol(symbol: str, scopes: list[Path], defined: list[str]) -> str:
    names = ', '.join(scope.name for scope in scopes)
    lines = [f"{names} {'does' if len(scopes) == 1 else 'do'} not define {symbol}."]
    if defined:
        shown = ', '.join(defined[:10])
        more = f", ... ({len(defined) - 10} more)" if len(defined) > 10 else ''
        lines.append(f"  It defines: {shown}{more}")
    return '\n'.join(lines)


def _print(msg: str):
    print(msg, flush=True)
