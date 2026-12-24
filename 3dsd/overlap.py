"""Letting a version's own source override the shared source it overlaps."""

import subprocess
from pathlib import Path

from .compiler import global_symbols
from .config import ProjectConfig
from .util import PipelineError


def yield_to_version(config: ProjectConfig, objects: list[tuple[Path, Path]],
                     work: Path) -> list[Path]:
    """The objects to link, with shared ones giving way to the version's own.

    When a version's file and a shared file at another path define the same
    symbol, the version's must win, but ld refuses two strong definitions. The
    shared object is linked from a copy, in `work`, where its definition is
    weak. C++'s vague-linkage duplicates fold by themselves. `_assign_owners`
    reports the overlaps the symbol CSV names; any others are reported here.
    """
    own = {}
    for obj, src in objects:
        if config.is_own(src):
            own.update(global_symbols(obj))
    if not own:
        return [obj for obj, _ in objects]
    out = []
    for i, (obj, src) in enumerate(objects):
        names = sorted(name for name, vague in global_symbols(obj).items()
                       if name in own and not (vague and own[name])) \
            if config.is_shared(src) else []
        if names:
            print(f"  {config.rel(src)}: {len(names)} symbol(s) taken from "
                  f"{config.version}'s own source: {', '.join(names)}")
            work.mkdir(parents=True, exist_ok=True)
            weak = work / f'{i}.o'
            result = subprocess.run(
                [str(config.objcopy_path()), *(f'--weaken-symbol={n}' for n in names),
                 str(obj), str(weak)], capture_output=True, text=True, check=False)
            if result.returncode != 0:
                raise PipelineError(f"objcopy failed on {obj}: {result.stderr.strip()}")
            obj = weak
        out.append(obj)
    return out
