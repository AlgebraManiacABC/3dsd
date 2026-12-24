# Multi-version support: Requirements

Many games shipped in several versions (regions, updates, etc.) that
share most of their code. 3dsd should meet the needs of a game's
complete decompilation, which includes multiple versions. This document
says what 3dsd must do to build several versions from one shared source tree.

**Must** is required for the first release; **should** may follow later.

## Goals

- One source file can match in multiple versions,
assuming that version "claims" the file or function.
- Existing single-version projects keep working unchanged.

## Terms

- **Version**: one released build of the game: its `code.bin` and the modules
  shipped with it. Identified by its folder name, e.g. `CTR-P-EAAE`.
- **Shared source**: the top-level `src/`, compiled for every version.
- **Version source**: `versions/<id>/src/`, compiled for that version only, with
higher precedence than the shared source.
- **Auto-generated name**: a name made from an address, such as
  `FUN_001288e8` or `DAT_00950368`.

## Layout

```
myproject/
├── config.yaml             settings for every version
├── src/<binary>/           shared source (where "binary" is code.bin or a module)
├── include/                shared headers
├── deps/                   shared dependencies
├── tools/                  ld, objcopy, objdiff-cli
└── versions/
    └── <id>/               one folder per version, all with the same rules
        ├── orig/           required
        ├── symbols/        required
        ├── config.yaml     optional: settings that differ, such as defines
        ├── src/<binary>/   optional: files only this version uses
        ├── include/        optional: headers only this version uses
        └── deps/           optional: dependencies only this version uses
```

- **L1.** A version must need only `orig/` and `symbols/`. Everything else in
  its folder is optional.
- **L2.** The shared `src/`, `include/` and `deps/` must be optional too. All
  of these arrangements are valid, and 3dsd treats them the same way:
  - all source is shared, and versions differ only by defines;
  - most source is shared, and some versions add or replace files;
  - all source belongs to versions, and nothing is shared yet.
- **L3.** Each version must have its own `build/`, `split/`, `link/`, `out/`,
  `build.ninja` and `objdiff.json`, inside its folder. Building one version
  must never change or invalidate another's output.
- **L4.** A version's binaries must be treated as a set. Modules refer to
  `code.bin` and each other by raw offset, so binaries from different versions
  are never mixed.
- **L5.** Versions may contain different binaries. Shared source for a binary
  that a version does not have is skipped for that version, with an exception:
  any binary can claim unowned code with an `external:` list.

## Configuration

```yaml
# config.yaml
compilers:
  armcc_4.1_1049: deps/armstd_4.1_1049

default:
  cc: armcc_4.1_1049
  flags: [--cpu=MPCore, -O3]

code.bin:
  "*.cpp": {cc: armcc_4.1_1049, flags: [--cpp, --cpu=MPCore, -O3, -Otime]}
```

```yaml
# versions/<id>/config.yaml
defines: [VERSION=2]

code.bin:
  ignored: [Item/RemovedInThisVersion.c]
  Item/Item.c: {cc: armcc_4.1_1049, flags: [--cpu=MPCore, -O2]}
```

- **C1.** The configuration file is named `config.yaml`. `cc.yaml` must still
  be accepted under its old name; having both in one folder is an error.
- **C2.** A folder with both a `config.yaml` and a `versions/` folder is a
  multi-version project. No setting declares it, or ranks the versions.
- **C3.** A version's `config.yaml` uses the same format as the shared one.
- **C4.** The two files combine as follows:

  | Setting | Rule |
  |---|---|
  | `compilers`, `presets`, `dependencies` | merged by name; the version's entry wins |
  | `default` | the version's replaces the shared one |
  | per-file and wildcard entries | the version's are tried first, then the shared ones |
  | `ignored`, `external` | both lists apply |
  | `defines` | both lists apply; the version's value wins for the same name |

- **C5.** `defines:` is a new key, and must be added to every compile for that
  version, dependencies included. It cannot be left to `flags:`, because a
  per-file entry replaces the default flags rather than adding to them.
- **C6.** 3dsd must not invent defines. Projects choose their own names and
  values, so that `#if VERSION >= 2` is possible.
- **C7.** A compiler path must be relative to the folder of the `config.yaml`
  it is written in. A dependency is looked for in the version's `deps/` first,
  then in the shared one.

## Source selection

- **S1.** A version's sources are the shared files, minus its `ignored` files,
  plus the files in its own `src/`, plus the files it declares as `external`.
- **S2.** A version file at the same path below `src/` as a shared file must
  replace it. The shared file is then not compiled for that version.
- **S3.** If a version file and a shared file at *different* paths define the
  same symbol, the version file must win and the overlap must be reported.
- **S4.** Include paths must be searched in this order: the version's
  `include/`, the shared `include/`, dependencies, then the compiler's own.
- **S5.** A shared file that provides no symbol for a version is normal and
  should not produce a warning. Each build prints one summary instead, e.g.
  `shared: 9,120 of 11,400 symbols are in symbols/code.bin.csv`.
- **S6.** A shared file that fails to compile for a version must fail that
  version's build, with the version named in the error, unless ignored or overwritten.
- **S7.** Code may be in different binaries in different versions. A binary is built
  from `src/<binary>/`, but also from any files, folders, or wildcards under its
  `external:` key. These are relative to `src/`, and may be from other binaries or even
  outside any binary source.
- **S8.** An `external:` entry that matches no file must be an error. A folder under
  `src/` that no binary uses in any version must be reported, as it might be a typo.
- **S9.** `ignored:` must apply only to the binary it is listed under. A file ignored
  for one binary may still be `external:` for another.
- **S10.** One file may serve several binaries. It is compiled for each and paired only
  with the symbols in that binary's CSV.
- **S11.** Compiler settings for an external file come from the binary being built,
  then from the folder the file is in.
  
For example, if a later version moved code from `code.bin` into a module:

```yaml
# versions/<id>/config.yaml
code.bin:
  ignored: [Indoor/*]             # optional: saves compiling it for nothing
ModuleIndoor.cro:
  external: [code.bin/Indoor]
```

Small differences belong in `#if` blocks in the shared file. A replacement
file does not receive later fixes to the shared copy, so it suits functions
that differ substantially.

## Symbols

Source is paired with a binary by symbol name, so a name in the shared source
must mean the same function in every version that uses it. Auto-generated names
break this: `FUN_001288e8` in one version and `FUN_001288e8` in another are
usually unrelated.

The intended workflow avoids the problem. Unidentified functions stay in their
version's own `src/`, and move to the shared `src/` once they are confirmed in
another version.

- **N1.** Version source must never be compiled for, or paired with, another
  version. Its auto-generated names therefore cannot clash with another
  version's.
- **N2.** Auto-generated names must be allowed in shared source, and paired by
  name like any other.
- **N3.** A build of every version must warn when shared source defines
  an auto-generated name that two or more versions have *at the address in the
  name*. Those are probably different functions. It is only a warning, as a
  function may simply not have moved.
- **N4.** For a stub named `<name>@<module>`, N3 must look at the symbol in
  the target module, not at the stub's own address.
- **N5.** A version may give a function an auto-generated name that contains a
  *different* address. This is how it says that its function at `0012a000` is
  the shared `FUN_001288e8`.
- **N6.** Doing N5 can clash with the version's own unidentified
  `FUN_001288e8`, as names must be unique. The error must say so, and suggest
  renaming the unidentified one.
- **N7.** A version's CSVs may be incomplete, exactly as today, but each of its
  binaries must have one. A missing CSV is an error.

## Commands

| Command | Effect |
|---|---|
| `build .` | build every version |
| `build versions/<id>` | build that version |
| `build src/code.bin/Item/Item.c` | partial build, for every version |
| `build src/code.bin/Item/Item.c --version <id>` | the same, for one version |
| `build versions/<id>/src/code.bin/Foo.c` | partial build, for that version |

- **B1.** With no version given, a command applies to every version.
  `--version` narrows it to one. This must hold for
  `build`, `progress`, `check`, `split`, `ninja`, `objdiff` and `clean`.
- **B2.** A path inside `versions/<id>/` must select that version. Combining
  it with a different `--version` is an error.
- **B3.** A build of every version must continue after one version fails, then exit
  with a failure and list which versions failed.
- **B4.** A build of every version must skip, and list, those whose `orig/` is
  missing or empty, as most contributors will not own every version. Asking
  for such a version by name is an error, so CI should name its versions.
- **B5.** Editing a shared file must rebuild only what depends on it in each
  version. Editing a version's configuration must affect only that version.

## Reports

- **P1.** Each version must have its own `report.json` in today's format, with
  the same unit names, so existing progress tracking keeps working.
- **P2.** Percentages must be measured against that version's own binaries.
- **P3.** A build of every version must end with one summary row per version.
- **P4.** A report should be able to list symbols that match in one version
  but not in another, as those are the likeliest to need an `#if`.

## Compatibility

- **M1.** A folder with `cc.yaml` or `config.yaml` next to `symbols/` must
  behave exactly as it does today when it is not inside a multi-version
  project.
- **M2.** Gradual conversion must be allowed. Adding a top-level `config.yaml` and
  `tools/` is enough; a version may keep its source, headers, dependencies and
  configuration where they are, and files move to the shared `src/` one at a
  time.
- **M3.** Converting a project, or moving a file from a version to the shared
  source, must not change that version's progress figures.
- **M4.** The README must explain how to convert a project.

## Performance

- **F1.** Building one version should take no longer than it does today.
- **F2.** Objects should eventually be reused between versions when the
  compiler, flags and preprocessed source are identical. Not in the first
  release: every version compiles every shared file.

## Done when

A small synthetic project with two versions shows that:

1. One shared file matches in both versions, at different addresses.
2. An `#if` block makes one function match in both.
3. A replacement file is used by its version only.
4. A function missing from one version causes no warning there.
5. Two versions can each have their own, unrelated `FUN_001288e8` in their own
   `src/`.
6. The same name in shared source gives the N3 warning.
7. A version with only `orig/` and `symbols/` builds, and so does a project
   with no shared `src/`.
8. Editing a version's configuration leaves the other version up to date.
9. Renaming the version folders changes nothing but the names in the output.

And on ACNL: the converted project reports the same figures as before (M3),
and a second version builds alongside it.

## Open questions

1. **Should N3 warn, or refuse to pair?** Proposal: warn. A wrong pairing
   normally shows up as a poor match, while refusing would hide functions that
   really did not move.
2. **Should a version be able to build on another version**, not just on the
   shared source? Proposal: no. It would bring back a ranking between versions.
