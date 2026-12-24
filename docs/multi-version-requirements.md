# Multi-version support: requirements

**Status: draft.** Nothing here is implemented yet. Target release: 0.5.0.

Many games shipped in several versions (regions, revisions, re-releases) that
share most of their code. Today each version is a separate 3dsd project with
its own copy of the source. This document says what 3dsd must do to build
several versions from one shared source tree.

**Must** is required for the first release; **should** may follow later.

## Goals

- One source file can match in every version that contains its functions.
- A version states only what makes it different.
- Existing single-version projects keep working unchanged.

### Not goals

- Generating `static.crs`, `.crr` or `.cro` link tables.
- Matching functions between versions automatically. That is a separate tool
  (the symbol porter); this work only needs the CSVs it would produce.
- Forcing versions together. One that shares little code can stay a separate
  project.

## Terms

- **Version**: one released build of the game: its `code.bin` and the modules
  shipped with it. Identified by its folder name, e.g. `CTR-P-EAAE`.
- **Base version**: the version the shared source is written against.
- **Shared source**: the top-level `src/`.
- **Auto-generated name**: a name made from an address, such as
  `FUN_001288e8`, `DAT_00950368` or `VF30_000001d4`.

## Layout

```
myproject/
├── config.yaml             shared configuration; names the base version
├── src/<binary>/           shared source, which is the base version's source
├── include/                shared headers
├── deps/                   shared dependencies
├── tools/                  ld, objcopy, objdiff-cli
└── versions/
    ├── CTR-P-EAAE/         the base version
    │   ├── orig/           required
    │   └── symbols/        required
    └── <other id>/
        ├── orig/           required
        ├── symbols/        required
        ├── config.yaml     optional: only what differs
        ├── src/<binary>/   optional: added or replacement files
        └── include/        optional: added or replacement headers
```

- **L1.** A version must need only `orig/` and `symbols/`. Everything else in
  its folder is optional, so a project may have no version `src/` at all and
  rely on defines alone.
- **L2.** The base version must not have a `src/` or `include/` of its own.
  Its source is the shared source; 3dsd reports an error if it finds either.
- **L3.** Each version must have its own `build/`, `split/`, `link/`, `out/`,
  `build.ninja` and `objdiff.json`, inside its folder. Building one version
  must never change or invalidate another's output.
- **L4.** A version's binaries must be treated as a set. Modules refer to
  `code.bin` and each other by raw offset, so binaries from different versions
  are never mixed.
- **L5.** Versions may contain different binaries. Shared source for a binary
  that a version does not have is skipped for that version.

## Configuration

```yaml
# config.yaml
base: CTR-P-EAAE

compilers:
  armcc_4.1_1049: deps/armstd_4.1_1049

default:
  cc: armcc_4.1_1049
  flags: [--cpu=MPCore, -O3]

code.bin:
  "*.cpp": {cc: armcc_4.1_1049, flags: [--cpp, --cpu=MPCore, -O3, -Otime]}
```

```yaml
# versions/<other id>/config.yaml
defines: [VERSION=2]

code.bin:
  ignored: [Item/RemovedInThisVersion.c]
  Item/Item.c: {cc: armcc_4.1_1049, flags: [--cpu=MPCore, -O2]}
```

- **C1.** The configuration file is named `config.yaml`. `cc.yaml` must still
  be accepted under its old name; having both in one folder is an error.
- **C2.** `base:` must name an existing version. Its presence is what makes a
  project multi-version.
- **C3.** A version's `config.yaml` uses the same format as the shared one,
  without `base:`.
- **C4.** The two files combine as follows:

  | Setting | Rule |
  |---|---|
  | `compilers`, `presets`, `dependencies` | merged by name; the version's entry wins |
  | `default` | the version's replaces the shared one |
  | per-file and wildcard entries | the version's are tried first, then the shared ones |
  | `ignored` | both lists apply |
  | `defines` | both lists apply; the version's value wins for the same name |

- **C5.** `defines:` is a new key, and must be added to every compile for that
  version, dependencies included. It cannot be left to `flags:`, because a
  per-file entry replaces the default flags rather than adding to them.
- **C6.** 3dsd must not invent defines. Projects choose their own names and
  values, for the base version too, so that `#if VERSION >= 2` is possible.
- **C7.** Paths in a version's `config.yaml` must follow the shared rules:
  source names are relative to `src/<binary>/`, compiler paths to the project
  root.

## Source selection

- **S1.** A version's sources are the shared files, minus its `ignored` files,
  plus the files in its own `src/`.
- **S2.** A version file at the same relative path as a shared file must
  replace it. The shared file is then not compiled for that version.
- **S3.** If a version file and a shared file at *different* paths define the
  same symbol, the version file must win and the overlap must be reported.
- **S4.** Include paths must be searched in this order: the version's
  `include/`, the shared `include/`, dependencies, then the compiler's own.
- **S5.** A shared file that provides no symbol for a version is normal and
  must not produce a warning. Each build prints one summary instead, e.g.
  `shared: 9,120 of 11,400 symbols are in symbols/code.bin.csv`.
- **S6.** A shared file that fails to compile for a version must fail that
  version's build, with the version named in the error.

Small differences belong in `#if` blocks in the shared file. A replacement
file does not receive later fixes to the shared copy, so it suits functions
that differ substantially.

## Symbols

Source is paired with a binary by symbol name, so a shared name must mean the
same function in every version. Auto-generated names break this: the base's
`FUN_001288e8` and another version's `FUN_001288e8` are usually unrelated.
Because the shared source is the base's source, unfinished `FUN_` files are
compiled for every version from the start.

- **N1.** Auto-generated names in shared source belong to the base version.
- **N2.** In any other version, a symbol whose name contains *its own address*
  must be treated as unidentified, and never paired with shared source. For
  example, `FUN_001288e8` at `001288e8`.
- **N3.** For a stub named `<name>@<module>`, N2 must be checked against the
  symbol in the target module, not the stub's own address.
- **N4.** A symbol whose name contains a *different* address must be paired
  normally. This is how a version says that its function at `0012a000` is the
  base's `FUN_001288e8`.
- **N5.** Doing N4 can clash with the version's own unidentified
  `FUN_001288e8`, as names must be unique. The error must say so, and suggest
  renaming the unidentified one.
- **N6.** Each build must report how many symbols N2 held back, so that they
  are not mistaken for missing work.
- **N7.** A version's CSVs may be incomplete, exactly as today.

## Commands

| Command | Effect |
|---|---|
| `build versions/<id>` | build that version |
| `build .` | build the base version |
| `build . --all-versions` | build every version |
| `build src/code.bin/Item/Item.c` | partial build, for the base version |
| `build src/code.bin/Item/Item.c --version <id>` | the same, for another version |
| `build src/code.bin/Item/Item.c --all-versions` | the same, for every version |

- **B1.** `--version` and `--all-versions` must work the same way for
  `build`, `progress`, `check`, `split`, `ninja`, `objdiff` and `clean`.
- **B2.** A path inside `versions/<id>/` must select that version. Combining
  it with a different `--version` is an error.
- **B3.** `--all-versions` must continue after one version fails, then exit
  with a failure and list which versions failed.
- **B4.** `--all-versions` must skip, and list, versions whose `orig/` is
  missing or empty, as most contributors will not own every version. Asking
  for such a version by name is an error, so CI should name its versions.
- **B5.** Editing a shared file must rebuild only what depends on it in each
  version. Editing a version's configuration must affect only that version.

## Reports

- **P1.** Each version must have its own `report.json` in today's format, with
  the same unit names, so existing progress tracking keeps working.
- **P2.** Percentages must be measured against that version's own binaries.
- **P3.** `--all-versions` must end with one summary row per version.
- **P4.** A report should be able to list symbols that match in one version
  but not in another, as those are the likeliest to need an `#if`.

## Compatibility

- **M1.** A project with `cc.yaml` or `config.yaml` next to `symbols/`, and no
  `base:`, must behave exactly as it does today.
- **M2.** The README must explain how to convert a project. For ACNL, that
  means moving `src/`, `include/`, `deps/` and the configuration from
  `versions/CTR-P-EAAE/` to the top level, and updating submodule and CI
  paths.
- **M3.** Converting a one-version project must not change its progress
  figures.

## Performance

- **F1.** Building one version should take no longer than it does today.
- **F2.** Objects should eventually be reused between versions when the
  compiler, flags and preprocessed source are identical. Not in the first
  release: every version compiles every shared file, about 13,700 for ACNL.

## Done when

A small synthetic project with two versions shows that:

1. One shared file matches in both versions, at different addresses.
2. An `#if` block makes one function match in both.
3. A replacement file is used by its version only.
4. A function missing from one version causes no warning there.
5. An unrelated function with the same `FUN_` name is not paired (N2), and a
   deliberately renamed one is (N4).
6. A version with only `orig/` and `symbols/` builds.
7. Editing a version's configuration leaves the other version up to date.

And on ACNL: the converted project reports the same figures as before (M3),
and a second version builds from the same source.

## Open questions

1. **Same function, same address.** Under N2, a function that did not move
   between versions is held back even though the pairing would be right.
   Proposal: an optional `Shared` CSV column that marks a row as confirmed.
2. **What `build .` means.** Proposed as the base version only, for speed. The
   alternative is every version.
3. **Dependencies that differ by version**, such as a newer SDK. Proposal:
   declare them under two names in the shared `deps/`, and let each version
   choose. No per-version `deps/` folder unless this proves awkward.
4. **Is one base enough?** If two groups of versions diverge heavily, each
   might want its own shared source. Proposal: use separate projects.
