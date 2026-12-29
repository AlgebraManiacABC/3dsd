"""Command-line entry point: python -m 3dsd <command> ...

Each command imports only what it uses. Ninja starts a fresh process for every
compile step -- thousands of them on a large project -- so keeping yaml and the
project loader out of that path is worth the function-level imports.
"""
# pylint: disable=import-outside-toplevel

import argparse
import sys
from pathlib import Path

from .util import PipelineError


def _build_parser() -> argparse.ArgumentParser:  # pylint: disable=too-many-statements
    parser = argparse.ArgumentParser(
        prog='3dsd',
        description='CTR (3DS) decompilation pipeline with Ninja integration',
    )
    sub = parser.add_subparsers(dest='command', required=True)

    def version_option(p: argparse.ArgumentParser):
        p.add_argument('--version', metavar='ID',
                       help='In a multi-version project: only versions/ID, not every version')

    def project_command(name: str, help_text: str, single_binary: bool = True):
        p = sub.add_parser(name, help=help_text)
        p.add_argument('dir', help='Project directory, or one version of it')
        version_option(p)
        if single_binary:
            p.add_argument('--single-binary', metavar='NAME',
                           help='Operate on only this binary')
        return p

    p_split = project_command('split', 'Split original binaries into per-symbol ELF objects')
    p_split.add_argument('--no-progress', action='store_true')

    p_ninja = project_command('ninja', 'Generate build.ninja')
    p_ninja.add_argument('--in-situ', '--roundtrip', action='store_true',
                         help='Also emit the in-situ rebuild (relink each original '
                              'with the compiled code that matches, and verify it)')

    project_command('objdiff', 'Generate objdiff.json')

    p_build = sub.add_parser('build', help='Build the project, or part of it')
    p_build.add_argument('dir', metavar='path',
                         help='The project directory for a full build, or a directory or '
                              'source file inside it to build and measure only that; '
                              'further paths after it are built and measured with it')
    version_option(p_build)
    p_build.add_argument('--symbol', metavar='NAME',
                         help='With a source file: measure only this symbol of it')
    p_build.add_argument('-j', '--jobs', type=int, default=None,
                         help='Number of parallel jobs')
    p_build.add_argument('-k', '--keep-going', action='store_true',
                         help='Keep going on errors')
    p_build.add_argument('--in-situ', '--roundtrip', action='store_true',
                         help='Also rebuild each original with the compiled code '
                              'wherever it matches and original bytes elsewhere, '
                              'verifying the result is identical. Off by default: '
                              'it measures no progress, and costs a split and '
                              'link of every symbol in every binary')
    p_build.add_argument('targets', nargs='*', default=None,
                         help='Full build: ninja targets (e.g. "compile"). '
                              'Partial build: more directories or source files')

    project_command('check', 'Verify recreated binaries against originals')

    p_clean = project_command('clean', 'Remove generated build output', single_binary=False)
    p_clean.add_argument('targets', nargs='*',
                         help='build, split, link, out, ninja, objdiff, all '
                              '(default: everything except split)')
    p_clean.add_argument('-n', '--dry-run', action='store_true',
                         help='List what would be removed without deleting')

    p_progress = project_command('progress', 'Report matching/in-progress function stats')
    p_progress.add_argument('--compare', action='store_true',
                            help='Also list shared symbols that match in one version '
                                 'but not in another')

    # --- internal commands, run by the rules in build.ninja ---
    p_compile = sub.add_parser('compile', help='Compile source file (internal)')
    p_compile.add_argument('--source', required=True)
    p_compile.add_argument('--output', required=True)
    p_compile.add_argument('--cc', required=True, dest='cc_path')
    p_compile.add_argument('--flags', default='')
    p_compile.add_argument('--define', action='append', default=[])

    p_lb = sub.add_parser('link-base', help="Link one binary's objdiff base ELF (internal)")
    p_lb.add_argument('dir', help='Project working directory')
    p_lb.add_argument('--binary', required=True)
    p_lb.add_argument('--ld', required=True)
    p_lb.add_argument('--output', required=True)

    p_ls = sub.add_parser('link-in-situ',
                          help='Relink one binary with its matching code (internal)')
    p_ls.add_argument('dir', help='Project working directory')
    p_ls.add_argument('--binary', required=True)
    p_ls.add_argument('--ld', required=True)
    p_ls.add_argument('--report', required=True)
    p_ls.add_argument('--output', required=True)

    p_tgt = sub.add_parser('objdiff-target', help="Cut one binary's objdiff target (internal)")
    p_tgt.add_argument('dir', help='Project working directory')
    p_tgt.add_argument('--binary', required=True)
    p_tgt.add_argument('--output', required=True)

    p_oj = sub.add_parser('objdiff-json', help='Write objdiff.json (internal)')
    p_oj.add_argument('--output', required=True)
    p_oj.add_argument('--unit', nargs=3, action='append', default=[],
                      metavar=('NAME', 'TARGET', 'BASE'),
                      help="One unit; BASE is '-', or an empty file, when there is none")

    p_rep = sub.add_parser('report', help='Save the objdiff-cli report (internal)')
    p_rep.add_argument('--tools', required=True, help="The project's tools/ directory")
    p_rep.add_argument('--output', required=True)

    p_cro = sub.add_parser('cro-from-elf',
                           help='Flatten a linked ELF into a CRO module (internal)')
    p_cro.add_argument('--linked', required=True)
    p_cro.add_argument('--original', required=True)
    p_cro.add_argument('--output', required=True)
    p_cro.add_argument('--objcopy', required=True)

    p_chkfile = sub.add_parser('check-file', help='Verify a single binary (internal)')
    p_chkfile.add_argument('--original', required=True)
    p_chkfile.add_argument('--built', required=True)
    p_chkfile.add_argument('--binary', required=True)
    p_chkfile.add_argument('--stamp', required=True,
                           help='Written on a match, removed on a mismatch')

    return parser


def _on_projects(args: argparse.Namespace, action, needs_originals: bool = True) -> int:
    """Run `action(folder)` on the project, or on each version it applies to.

    Returns the exit code; an action fails by returning False.
    """
    from .versions import print_outcome, run_each, select
    selection = select(Path(args.dir), args.version)
    if selection is None:
        return 1 if action(Path(args.dir)) is False else 0
    ok = run_each(selection, lambda folder: action(folder) is not False, needs_originals)
    if selection.every:
        print_outcome(selection)
    return 0 if ok else 1


def _on_configs(args: argparse.Namespace, action) -> int:
    """`_on_projects`, with each project loaded."""
    from .config import ProjectConfig
    return _on_projects(
        args, lambda folder: action(ProjectConfig.load(folder, args.single_binary)))


def _progress(args: argparse.Namespace) -> int:
    from .config import ProjectConfig
    from .objdiff import report_progress
    from .versions import print_differences, print_summary, run_each, select
    selection = select(Path(args.dir), args.version)
    if args.compare and (selection is None or not selection.every):
        raise PipelineError("--compare needs every version of a multi-version project.")
    if selection is None:
        report_progress(ProjectConfig.load(Path(args.dir), args.single_binary))
        return 0
    configs = {}

    def report(folder: Path) -> bool:
        config = configs[folder.name] = ProjectConfig.load(folder, args.single_binary)
        report_progress(config)
        return True

    ok = run_each(selection, report)
    if args.compare:
        print_differences(selection, configs)
    if selection.every:
        print_summary(selection)
    return 0 if ok else 1


def _run(args: argparse.Namespace) -> int:  # pylint: disable=too-many-return-statements
    """Dispatch one parsed command; returns the process exit code."""
    match args.command:
        case 'split':
            from .split import run_split
            return _on_configs(args, lambda c: run_split(c, not args.no_progress))
        case 'ninja':
            from .ninja import generate_ninja
            return _on_configs(args, lambda c: generate_ninja(c, args.in_situ))
        case 'objdiff':
            from .objdiff import generate_objdiff
            return _on_configs(args, generate_objdiff)
        case 'build':
            from .build import run_build
            ok = run_build(Path(args.dir), args.jobs, args.keep_going,
                           args.targets, args.in_situ, args.symbol, args.version)
            return 0 if ok else 1
        case 'check':
            from .check import run_check
            return _on_configs(args, run_check)
        case 'clean':
            from .clean import run_clean
            return _on_projects(
                args, lambda folder: run_clean(folder, args.targets, args.dry_run),
                needs_originals=False)
        case 'progress':
            return _progress(args)
        case 'compile':
            from .compiler import compile_source
            returncode = compile_source(
                source=Path(args.source),
                output=Path(args.output),
                cc=Path(args.cc_path),
                flags=[*(args.flags.split(',') if args.flags else []),
                       *(f'-D{define}' for define in args.define)],
                depfile=Path(args.output + '.d'),
            )
            return 0 if returncode == 0 else 1
        case 'link-base':
            from .config import ProjectConfig
            from .objdiff import link_selected_base
            config = ProjectConfig.load(Path(args.dir), args.binary)
            return link_selected_base(config, args.binary, Path(args.ld), Path(args.output))
        case 'link-in-situ':
            from .insitu import link_in_situ
            return link_in_situ(Path(args.dir), args.binary, Path(args.ld),
                                Path(args.report), Path(args.output))
        case 'objdiff-target':
            from .config import ProjectConfig
            from .objdiff import build_target
            config = ProjectConfig.load(Path(args.dir), args.binary)
            build_target(config, args.binary, config.out_dir / 'objdiff_base' / args.binary,
                         Path(args.output), config.get_decompiled_data(args.binary))
        case 'objdiff-json':
            from .objdiff import has_base, write_objdiff_json
            write_objdiff_json(Path(args.output),
                               [(name, target, base if base != '-' and has_base(Path(base))
                                 else None) for name, target, base in args.unit])
        case 'report':
            from .objdiff import generate_report
            generate_report(Path(args.tools), Path(), Path(args.output))
        case 'cro-from-elf':
            from .recreate import cro_from_elf
            cro_from_elf(Path(args.linked), Path(args.original),
                         Path(args.output), Path(args.objcopy))
        case 'check-file':
            from .check import verify_file
            ok = verify_file(Path(args.original), Path(args.built), Path(args.stamp),
                             args.binary)
            return 0 if ok else 1
    return 0


def main():
    """Parse the command line and run it, exiting with its status."""
    args = _build_parser().parse_args()
    try:
        status = _run(args)
    except PipelineError as e:
        print(f"Error: {e}", file=sys.stderr)
        status = 1
    sys.exit(status)


if __name__ == '__main__':
    main()
