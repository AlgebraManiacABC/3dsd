# 3dsd — 3DS Decompilation Pipeline

A build pipeline for matching decompilations of 3DS binaries (`code.bin` and
`.cro` modules). It compiles your decompiled sources with the original ARM
compiler, finds every function and data object they define, and measures them
against the original binary with [objdiff](https://github.com/encounter/objdiff)
to report progress. With `--in-situ` it also rebuilds each
original binary with your compiled code wherever it matches, checking that the
result is the original byte for byte.

ALL work done in Claude Code using Opus 4.6 and Fable 5 models.

## Requirements

- Python 3.10+ with `pip install pyyaml ninja`
- The ARM compiler (armcc) the game was built with — **not bundled**; point
  `config.yaml` at your install (see below)
- GNU `ld` and `objcopy` for ARM in the project's `tools/` directory
  (binutils 2.36+ preferred: `ld --force-group-allocation` tidies up the
  objdiff base ELF, and is skipped when unsupported)
- `objdiff-cli`, on PATH or in the project's `tools/` directory, for the
  progress figures. Everything else runs without it. The objdiff GUI is
  optional, for per-function diffs.

## Project layout

```
myproject/
├── orig/           original binaries (code.bin, *.cro, static.crs, exheader)
├── symbols/        one CSV per binary: code.bin.csv, ModuleX.cro.csv ...
├── relocs/         optional; known references, one CSV per binary: code.bin.csv ...
├── src/
│   └── code.bin/   sources for that binary (any folder structure below)
├── include/        optional; added as -Iinclude to every source
├── deps/           referenced external source trees, one directory each
├── tools/          ld, objcopy (optionally objdiff-cli, armcc installs)
└── config.yaml     compiler configuration (`cc.yaml`, its old name, still works)
```

A game released in several versions can be built from one shared source tree:
see [Several versions of a game](#several-versions-of-a-game).

Everything else is generated and safe to delete (see `clean` below):

```
├── build/          compiled translation units, mirroring src/ (code.bin/Item/Item.c.o)
├── split/          per-symbol .o carved out of the original binary (--in-situ)
├── link/           <bin>_linked, its .map and the compiled pieces it used (--in-situ)
├── out/            objdiff_base/, objdiff_target/, report.json, recreated binaries
├── build.ninja     generated build graph
└── objdiff.json    generated objdiff project
```

A top-level `include/` directory, if present, is added as `-Iinclude` to every
source in the project, ahead of any dependency or toolchain headers. Reconstructed
types belong there and are reachable as `#include "types.h"` from any depth,
rather than each file counting directories back to them. Nothing breaks if you
already list it in `flags:` — it is not added twice — and a project without the
directory is unaffected.

Every binary in `orig/` needs a symbol CSV, though it need not be complete; a
missing one is an error. Symbol CSVs have the header `Location,Name,Mode,Size,Segment`, e.g.
`00100000,Entry,$a,00000002,".text"` (`$a` = ARM, `$t` = Thumb, `$d` = data;
hex sizes).

Every byte the CSV leaves unnamed has to be guessed at, and the pipeline does
not guess: a gap becomes an unnamed `pad_` symbol, which in `.text` objdiff
counts as an unmatched function. The commonest gap is a function's literal
pool, which armcc places right after the function's last instruction, outside
its symbol. Each build lists the gaps, those right after a decompiled
function first. Label them in the CSV: a `$d` entry in `.text` is measured as
data, not code. Every `$d` label between a decompiled function and the next
code symbol belongs to that function's pool, gaps between them included, and
the pool is compared with the one armcc emitted (cut at armcc's own `$d`
mapping symbols), so a wrong constant or address shows in the data figures.
Any other `$d` label goes with the undecompiled data.

Rows named exactly `$a`, `$t` or `$d` are **mapping rows**, as ELF names its
mapping symbols: they name nothing, they mark what kind of bytes begin there.
A function row runs from its entry to its last instruction, exactly as
armcc's own symbol does, and mapping rows inside it mark its mid-function
literal pools and the code after them:

```
"00101000","foo","Global",$t,00000058,".text"   <- foo, entry to last instruction
"00101020","$d","Global",$d,00000008,".text"    <- a pool inside foo
"00101028","$t","Global",$t,00000030,".text"    <- foo's code resumes
"00101058","$d","Global",$d,00000008,".text"    <- foo's trailing pool, outside it
```

A mapping row runs until the next one or the end of the symbol it sits in.
A `$d` whose Size ends sooner ends there: the unnamed bytes after it are
taken for code, never as more of the pool. A Size that runs past the next
row or symbol is reported and cut short. A `$d`
row outside every symbol is unnamed data: right after a decompiled function
it is that function's trailing pool, as above. Mapping rows are exempt from
the unique-name check.

Pools are data wherever they sit. A decompiled function whose pools are
marked is cut in two on both sides: its code ranges, laid end to end, become
`.text:<function>`, compared instruction for instruction, and its pools --
the ones in its middle and the one after it -- become `.pool:<function>`,
compared word for word. The compiled side is cut at armcc's own mapping
symbols. A decompiled function whose compiled version holds a pool the CSV
does not mark is reported, and is compared whole -- pool words and all --
until the rows are added, so it cannot reach 100% before then.

Put the title's `exheader.bin` in `orig/` too. It records where `code.bin`'s
`.text`, `.rodata` and `.data` really begin and end, and when it is present
each symbol's segment is taken from its address rather than the `Segment`
column, with a warning listing any labels that disagree. That matters for
`--in-situ`: the linker gathers all `.rodata` before all `.data`, so one
mislabelled object is moved out of address order and the verify fails.
Progress does not depend on the labels.

An optional `Namespace` column may follow `Name`
(`Location,Name,Namespace,Mode,Size,Segment`). Anything whose namespace is
`std` or starts with `std::` is treated as C++ standard library code linked in
from a `.a` rather than written by the original developers: its bytes are
written into the objdiff target but left without a symbol, so they drop out of
`total_code` and the function count and no longer weigh down the completion
percentage. The split and the relink are unaffected — the final binary is
still byte-perfect. Note that objdiff measures data by section size, so
discounting only moves the code figures; `std` entries in `.rodata` still show
up in the data total.

### References

The split objects of `--in-situ` hold original bytes, with every known reference
written as a relocation against a symbol, so that they can be linked at other
addresses. 3dsd never guesses that a number is a pointer. References come from:

- **The CRO tables**, which list every pointer in a module and all it imports.
  `static.crs` lists those in `code.bin` that point into modules. An import is
  named from the other binary's symbol CSV, as `<module>:<name>` or
  `|static|:<name>`, so it never binds to the module's own symbol of that name.
  If the other binary is not there, it stays a plain address, with a warning.
- **`relocs/<binary>.csv`**, optional, for everything else: the pointers inside
  `code.bin`, and branches.

```
Location,Type,Target,Addend
008f7794,ABS32,_ZN5AcNpcD1Ev,0
```

`Location` is as in the symbol CSV and `Target` is a name from it. `Addend` is
the distance from the target: hex, may be negative, 0 if blank. Leave out the
Thumb bit and the processor's 8- or 4-byte branch offset; 3dsd adds both.

| Type       | What is at the location                            |
|------------|----------------------------------------------------|
| `ABS32`    | a pointer                                          |
| `REL32`    | a distance from the word itself                    |
| `CALL`     | an ARM `bl` or `blx` without a condition           |
| `JUMP24`   | an ARM `b`, or a `bl` with a condition             |
| `THM_CALL` | a Thumb `bl` or `blx`                              |
| `NONE`     | not a reference; ignored, with a warning           |

Every row is checked against the original bytes. A wrong value, an unknown
target or type, a row that repeats or overlaps another, and one that contradicts
a CRO table are errors, and each is named.

A module's symbol CSV gives `.text`, `.rodata` and `.data` as file offsets.
`.bss`, which is not in the file, starts at `80000000`, where Ghidra's CTRLoader
puts it.

The split prints each binary's references by source, and how many it had to leave
as plain bytes.

## Compiler & tools setup

The pipeline needs two things in addition to your sources and symbols:

1. **`tools/`** — GNU binutils for ARM (`ld` and `objcopy`). These are the
   standard `arm-none-eabi-` binutils from [devkitPro](https://devkitpro.org/)
   or any ARM GCC toolchain. Copy or symlink the executables into `tools/`:

   ```
   tools/
   ├── ld           (or ld.exe)
   └── objcopy      (or objcopy.exe)
   ```

2. **armcc** — the ARM Compiler that the game was originally built with. The
   pipeline does **not** bundle it. You need the exact version that matches the
   original binary (different builds produce different code). Each compiler
   install is a directory containing `bin/armcc` and `include/`.

   Point `config.yaml` at your install(s) in one of two ways:

   - **Named in `compilers:`** (recommended) — map a version-tagged name to
     the install root. The name format `armcc_<version>_<build>` is verified
     at runtime against `armcc --vsn`:

     ```yaml
     compilers:
       armcc_4.1_1049: C:/armcc_4.1_b1049
       armcc_5.0_169:  /opt/armcc/5.0/b169
       armcc_4.1_894:  deps/armstd_4.1_894    # relative to the project
     ```

     A relative path is resolved against the project directory, not the
     directory the command is run from, so vendoring a toolchain under `deps/`
     keeps `config.yaml` free of machine-specific absolute paths.

   - **Placed in `tools/`** — drop the install directory (or a symlink) in
     `tools/` and reference it by directory name:

     ```yaml
     default:
       cc: armcc_4.1_1049      # looks for tools/armcc_4.1_1049
     ```

   The compiler's own `include/` directory is appended to the flags
   automatically (`-I<install>/include`).

## config.yaml

```yaml
compilers:
  armcc_4.1_1049: C:/armcc_4.1_b1049

default:
  cc: armcc_4.1_1049
  flags: []

presets:
  thumb: {cc: armcc_4.1_1049, flags: [--thumb]}

code.bin:
  ignored: [wip/*]
  presets:
    thumb: [FUN_00100794.c]
  "*.cpp":
    cc: armcc_4.1_1049
    flags: [--cpu=MPCore, -O3, --split_sections, -Iinclude]
```

`--split_sections` is optional. Symbols are discovered from each object's
symbol table, which names every function and data object whether they share
one `.text` or sit in `i.NAME` sections of their own, so progress is measured
the same either way. Use it or not to match how the game was built.

## Referencing external dependencies

3DS games share libraries — `nw4c`, `nnsdk`, zlib, libpng — and some of them
are decompilation projects in their own right. Rather than copying that code
into `src/`, point at it: put it under `deps/<name>` (a git submodule is the
natural way, and pins a revision for free) and describe it in `config.yaml`.

Nothing is assumed about the dependency's own layout. It is treated as an
inert directory of files, and *everything* about how to build it is declared by
your project — which is what lets an arbitrary upstream repo be used
unmodified.

```yaml
dependencies:
  libpng:
    sources: ["."]        # directories under deps/libpng to compile
    include: ["."]        # -I roots under deps/libpng
    "*.c":
      cc: armcc_4.1_894
      flags: [--cpu=MPCore, -O3, --split_sections]

code.bin:
  dependencies: [libpng]  # binaries declare what they consume
```

A dependency entry accepts everything a binary entry does — `ignored:`,
`presets:`, wildcards and per-file `{cc, flags}` overrides — and falls back to
`default:` like anything else. The only difference is that its paths are
relative to the dependency root instead of `src/<binary>/`.

- `sources:` is required. Use `[]` for a headers-only reference; nothing is
  inferred from the dependency's layout.
- `include:` directories are added as `-I` to **every** source compiled for a
  binary that declares the dependency, so your own code can include its
  headers, and one dependency can include another's.
- Dependency files are compiled as ordinary translation units and measured
  per symbol, exactly like your own sources, and count toward the binary's
  progress. A dependency serving several binaries is compiled once per binary.
- Your own sources always win: if a file under `src/` and a dependency file
  define the same symbol, `src/` claims it and the overlap is reported.
- A dependency usually defines far more than any one game uses. Files that
  claim nothing are skipped silently and never reach the build graph; instead
  one summary line is printed per dependency:

  ```
  libpng @a3f91c2: 53 of 198 discovered symbols are in symbols/code.bin.csv
  ```

A headers-only entry is also the way to give a bare `tools/` compiler its
standard headers. armcc does not locate its own `include` directory — the
`-I` is what makes `<string.h>` resolve — and the pipeline can only add it
automatically when config.yaml names an install root under `compilers:`, or when
`tools/<name>` is a directory. When the compiler is a lone executable in
`tools/`, point a dependency at its headers instead:

```yaml
dependencies:
  armcc-headers:
    sources: []
    include: ["."]      # deps/armcc-headers -> the compiler's include dir

code.bin:
  dependencies: [armcc-headers]
```

**This only works if the binary's symbol CSV uses the dependency's symbol
names.** That code is already inside `code.bin` at real addresses; if the CSV
calls those addresses `FUN_0034a1c0`, a perfectly decompiled library will claim
nothing. That summary line is how you find out.

Not everything under `deps/` belongs in your repository. A decompiled library
is normally a submodule, but a vendored toolchain — a compiler and its
standard headers — is licensed material that must not be committed. Ignore
those, keeping the directory itself:

```gitignore
deps/armstd_4.1_894/*
!deps/armstd_4.1_894/.gitkeep
```

Git cannot track an empty directory, so the `.gitkeep` is what keeps it in the
tree. A directory holding nothing but dotfiles counts as empty, so a fresh
clone gets the same "uninitialised submodule" message as a missing one rather
than compiling on and failing later with `cannot open source input file
"stdio.h"`.

The pipeline never runs git commands that write. If `deps/<name>` is missing or
empty — the usual uninitialised-submodule case — it says so and names the fix.

## Several versions of a game

Regions and updates of a game share most of their code. Give each version a
folder under `versions/`, and keep what they share at the top:

```
myproject/
├── config.yaml             settings for every version
├── src/<binary>/           shared source, compiled for every version
├── include/, deps/         shared headers and dependencies
├── tools/                  ld, objcopy, objdiff-cli
└── versions/
    ├── CTR-P-EAAE/
    │   ├── orig/           required
    │   ├── symbols/        required
    │   ├── config.yaml     optional: settings that differ
    │   ├── src/<binary>/   optional: source for this version only
    │   └── include/, deps/ optional: headers and dependencies for this version only
    └── CTR-P-EAAJ/ ...
```

A `config.yaml` beside a `versions/` folder is all that makes a project
multi-version. No version ranks above another, and any mix of shared and
per-version source works. Each version has its own `build/`, `split/`,
`link/`, `out/`, `build.ninja` and `objdiff.json` in its folder.

```yaml
# versions/CTR-P-EAAJ/config.yaml
defines: [VERSION=2]            # -D for every compile, dependencies included

code.bin:
  ignored: [Item/RemovedInThisVersion.c]
  Item/Item.c: {cc: armcc_4.1_1049, flags: [--cpu=MPCore, -O2]}
```

**Settings.** A version's `config.yaml` has the same format as the shared one.
`compilers`, `presets` and `dependencies` merge by name and `defines` by macro,
the version's winning; its `default` replaces the shared one; its per-file and
wildcard rules are tried first; both `ignored` and `external` lists apply. A
relative compiler path is relative to the file it is written in. Dependencies,
headers and relative `-I` flags are looked for in the version's folder, then
in the shared one.

**Source.** A version file at the same path below `src/` as a shared file
replaces it. (An `ignored:` entry for such a path means the shared copy.) If
the two are at different paths but define the same symbol, the version's wins
and the overlap is reported. Put small differences in `#if VERSION >= 2` in the
shared file, as a replacement does not receive later fixes to it.

**Unidentified functions.** Source is paired by name, so a name in shared source
must mean the same function everywhere. Keep `FUN_001288e8` in its version's own
`src/` until it is identified. A build of every version warns when shared source
defines such a name and several versions have it at that very address. To say
that a function at another address *is* the shared `FUN_001288e8`, give it that
name in the version's CSV.

**Code in another binary.** `external:` lets a binary claim files, folders or
wildcards from anywhere under `src/`. If a later version moved code from
`code.bin` into a module:

```yaml
code.bin:
  ignored: [Indoor/*]             # optional: saves compiling it for nothing
ModuleIndoor.cro:
  external: [code.bin/Indoor]
```

An external file takes its compiler settings from the binary being built, with
rules matched against its path below `src/`, then from the entry named after
the folder it is in. `ignored:` works on that same path. One file may serve
several binaries.

### Building versions

| command | effect |
|---|---|
| `build .` | every version |
| `build versions/<id>`, or `build . --version <id>` | that version |
| `build src/code.bin/Item/Item.c` | partial build, for every version that uses the file |
| `build src/code.bin/Item/Item.c --version <id>` | the same, for one version |
| `build versions/<id>/src/code.bin/Foo.c` | partial build, for that version |

`progress`, `check`, `split`, `ninja`, `objdiff` and `clean` choose versions the
same way. A command for every version carries on past one that fails, then
exits with a failure and lists it. It skips, and lists, versions whose `orig/`
is empty; asking for one by name is an error, so CI should name its versions.
A build ends with one progress row per version, and
`progress . --compare` lists shared symbols that match in one version but not
in another.

### Converting a project

1. Create the new top folder with a `versions/` folder, and move the whole
   project to `versions/<id>/`.
2. Move `tools/` from there to the top.
3. Add a top-level `config.yaml`. It may be empty while the version keeps its
   own `config.yaml` (or `cc.yaml`), source, headers and dependencies.
4. Run `python -m 3dsd build .`. The version's figures should be unchanged.
5. Move settings, headers and source to the top as you like, one file at a
   time, and add the other versions' `orig/` and `symbols/`.

Moving a file to the shared `src/` changes the path the compiler is given, from
`src/...` to `../../src/...`, so code that embeds `__FILE__` compiles to a
different string. When you add a version header that hides a shared one of the
same name, run `clean` on that version: ninja cannot tell that the files
including it are out of date.

### config.yaml reference

| Key | Scope | Description |
|-----|-------|-------------|
| `compilers:` | top-level | Map of compiler names to install roots; relative paths resolve against the project |
| `default:` | top-level | Fallback `{cc, flags}` for any file without a specific rule |
| `defines:` | top-level | List of `NAME` or `NAME=value`, passed as `-D` to every compile, dependencies included |
| `presets:` | top-level | Named `{cc, flags}` bundles reusable across binaries |
| `dependencies:` | top-level | Map of dependency name to its build config; it lives at `deps/<name>` |
| `<binary>:` | top-level | Per-binary overrides (key = binary filename, e.g. `code.bin`) |
| `dependencies:` | per-binary | List of dependency names this binary consumes |
| `ignored:` | per-binary | List of glob patterns for source files to skip |
| `external:` | per-binary | Files, folders or globs under `src/`, from outside `src/<binary>/`, to compile for this binary too |
| `presets:` | per-binary | Map of preset name to list of files/globs that use it |
| `<filename>:` | per-binary | Direct `{cc, flags}` for one source file (path under `src/<binary>/`, or a bare file name) |
| `"<glob>":` | per-binary | Wildcard `{cc, flags}` applied to matching source files |

Rules are resolved in order: direct filename match > preset match > wildcard
match > `default`. The first match wins.

## Usage

```bash
python -m 3dsd build .
```

This generates `build.ninja` and `objdiff.json`, compiles every source, links
the objdiff base ELF, cuts the objdiff target, and prints progress. Every step
up to and including objdiff-cli's report is a ninja edge, so a build with
nothing changed skips them all and `.ninja_log` times each one; `ninja
progress` builds just the report. It does not touch `split/`: the
objdiff target is cut from the original binary and the symbol CSV, so decomp
progress never needs the originals taken apart.

Compiler output is condensed. A file that compiles with warnings takes one
line, its warnings counted rather than shown --
`[12/3562] src/code.bin/foo.c: 2 warnings`, in orange -- and a file with
errors prints the compiler's full output in red.

A file that fails to compile fails the build, like any other ninja step;
`objdiff.json` and the progress report are then left as the last successful
build left them. Add `-k` to compile everything that can be compiled first, so
every error shows in one run.

### Building part of a project

Give `build` a directory or file inside the project instead of the project
itself, and only that part is built and measured:

```bash
python -m 3dsd build src/code.bin/Item              # every source under Item/
python -m 3dsd build src/code.bin/Item/Item.c       # one file
python -m 3dsd build src/code.bin/Item/Item.c src/code.bin/Item/Bag.c   # several files (or directories)
python -m 3dsd build src/code.bin/Item/Item.c --symbol Item_Clear   # one symbol of it
```

The project is found by walking up from the path to the nearest directory
with a `config.yaml` and `symbols/` (or `versions/`). Only the named sources are compiled, with
everything the compiler says about each shown in full. They are linked into
a base of their own, and the target measures only the symbols they define
(or the one `--symbol` names); every other byte keeps its place, unmeasured.
The report lists each function and data object with its match. Everything
goes to `out/partial/`: `build.ninja`, the project's `objdiff.json`, its
base and target and `out/report.json` stay as the last full build left them.
As in a full build, a file that fails to compile fails the build: every
selected file is still compiled, so all the errors show at once, but nothing
is linked or reported.

```bash
python -m 3dsd build . --in-situ
```

also rebuilds each original binary (`--roundtrip`, its old name, still works).
Every function and data object that objdiff scores at 100% is linked from your
compiled code, at its original address; everything else is original bytes. The
result must hash identically to `orig/`, or the build fails. It tests 3dsd and
the claim that a function matches; it does not measure progress, which is the
same either way.

A function and its literal pools are used together or not at all. A name a
function refers to resolves to its address in the CSV, and an unnamed literal to
the original's copy once their contents are confirmed equal. A function with a
reference that cannot be resolved is left as original bytes. The summary counts
what came from source and lists the matching functions left out, with the reason.

If a function that objdiff scores at 100% still links to different bytes, the
mismatch names it, its source file and the reference that differs.

The pointers in a module are zero in the file, for the loader to fill in, so
objdiff cannot compare them. `--in-situ` does, with the CRO tables: a compiled
function or data object with a pointer to something else fails the build, and
every such pointer is named. In a vtable that is commonly an override the source
does not declare, or a function the module's symbol CSV does not name yet.
A module's `.data` is not rebuilt from source, so pointers in it
are not checked.

Without `objdiff-cli` there are no scores, and only original bytes are used. The
option is off by default because it costs a split and a link of every symbol in
every binary. Use it in CI, and when the split, the linker script or the CRO
rebuild changes. Other commands:

| command | purpose |
|---|---|
| `python -m 3dsd progress .` | progress report without building |
| `python -m 3dsd check .`    | verify `out/` binaries match `orig/` (needs `--in-situ` first) |
| `python -m 3dsd split .`    | (re)split originals into `split/` |
| `python -m 3dsd ninja .`    | regenerate `build.ninja` only (`--in-situ` for the full graph) |
| `python -m 3dsd objdiff .`  | regenerate `objdiff.json` only |
| `python -m 3dsd clean .`    | remove generated output |

(`3dsd` starts with a digit, so there is no `import 3dsd` / pip script — always
invoke it as `python -m 3dsd`.)

### clean

`clean` takes any number of targets — `build`, `split`, `link`, `out`, `ninja`
(`build.ninja` + ninja's logs), `objdiff` (`objdiff.json`), or `all`. With no
target it removes everything **except `split/`**, which is expensive to
regenerate. Use `-n` / `--dry-run` to list what would go without deleting.

```bash
python -m 3dsd clean . --dry-run
```

Because `clean` removes `build.ninja`, run `python -m 3dsd ninja .` (or any
`python -m 3dsd build .`) before invoking bare `ninja` again.

## Writing sources

Source layout is free. Put one function in a file named after it, put a whole
translation unit's worth in one file, use C or C++ — the pipeline compiles each
file once, reads the symbol table of the object, and claims every function and
data object it finds that the symbol CSV also names.

- **One function per file**: name the file after the symbol
  (`FUN_00123456.c`, `_Z9ActNpCharP6NpChar.cpp`).
- **Many functions per file**: any filename works, including a name that
  happens to be one of the functions inside (`inflate.c` holding `inflate`,
  `inflateEnd` and `inflateReset`).
- **C++**: symbols are matched under their mangled names, which is what the
  symbol CSV holds, so nothing is needed beyond the right compiler flags.
  Template instantiations are found like any other function.
- **Data**: a global the CSV names is claimed and measured like a function,
  in whichever of `.rodata` or `.data` the compiler put it.
- Files are identified by their path under `src/<binary>/`, so `zlib/util.c`
  and `png/util.c` are distinct, as are `foo.c` and `foo.cpp`.
- If two files define the same symbol, the file *named* after it wins; failing
  that, the first in path order does, and the overlap is reported. Vtables,
  RTTI records and template instantiations that every translation unit emits
  are folded silently, as the linker would. Two files with the same **strong**
  definition will still break the objdiff base link — that is a genuine
  conflict in the sources, not something to paper over.
- Keep a function's CSV size to its instructions. armcc places the literal
  pool after them inside the function's own section, so the compiled symbol is
  often a few bytes longer; objdiff diffs over the target symbol's extent and
  still scores such a function 100%.
- **Calls and addresses**: the objdiff target is cut from a linked binary, so
  every call and address load in it is already resolved, while the base's are
  relocations. For each symbol the base defines, the target gets the
  relocations its compiled twin implies: `bl`/`blx`/`b` and literal-pool
  words are found by a masked search, the address each reaches is named from
  the symbol CSV, and the bytes are put back in unlinked form. Without this
  no function that calls anything could reach 100%. Name callees and globals
  in the CSV as the compiler does, or the relocations will not pair. The
  stubs armlink makes keep the names it gives them: a call through an import
  stub (`_Z6b_funci@|static|`) or a veneer (`$Ven$AA$L$$_Z6b_funci`) is
  written as one to `_Z6b_funci`, which is what the compiled object says. String
  literals and statics, which armcc refers to through their section, are
  matched by content instead. See `3dsd/reloc.py`.

Ninja compiles every source exactly once, with the flags `config.yaml` gives it
now. `build.ninja` depends only on the project's settings (`config.yaml`, the
symbol CSVs, the originals and 3dsd's own code): when one changes, ninja
reruns `3dsd ninja`, which compiles nothing, and carries on with the new
graph. Which sources the objdiff base links is decided when it is linked,
from the symbols each object defines. Edits to headers recompile the sources
that include them. Bare `ninja` works the same way, but it cannot see a
source added or removed; `3dsd build` regenerates `build.ninja` for that, or
run `python -m 3dsd ninja .`.

See [docs/multi-function-sources.md](docs/multi-function-sources.md) for how
the objdiff base ELF is assembled and why it needs its own linker script.

## Progress output

One row per binary, plus a `Total` row when there is more than one:

```
  Binary   |       Code bytes |  Code % | Fuzzy Code % |      Data bytes |  Data % | Fuzzy Data % | Total bytes | Total %
  ---------+------------------+---------+--------------+-----------------+---------+--------------+-------------+--------
  code.bin | 13,952 / 290,816 | 4.7975% |     13.1438% | 9,646 / 204,800 | 4.7100% |      4.7100% |     495,616 | 4.7613%
```

Code and data are measured separately, each against its own size, because
objdiff reports them that way:

- **Code bytes / Code %** — bytes in functions that match exactly, out of
  objdiff's `total_code`.
- **Fuzzy Code %** — partial credit for functions still in progress, so it is
  always ≥ *Code %*.
- **Data bytes / Data %** — matched data out of `total_data`. objdiff credits
  a data section only once it matches completely, so every decompiled object
  is given a section of its own (`.rodata:gEnts`, `.data:gTable`) in both the
  base and the target: each one that matches exactly counts, whatever the
  others do. These are not the original translation units, only a finer
  grain for the same measurement.
- **Fuzzy Data %** — how far along the data is: the size-weighted mean of
  objdiff's per-section fuzzy percentages, which objdiff does not total itself.
- **Total bytes / Total %** — code and data together, the closest thing to
  whole-binary completion.

Only data you have actually decompiled is paired and diffed. Everything else
is routed to a section the base never has, because objdiff's data diff is
quadratic in section length: pairing all of New Leaf's 1.13 MB `.rodata`
would take over an hour.

A `-` means an exact zero — a binary nobody has started, or a CRO with no data
section of its own. A value that merely rounds to `0.0000%` keeps its digits,
because it is real progress.

Values that move during a decomp are coloured on a red → yellow → green scale
by how complete they are; fixed denominators are left uncoloured. Exact zeros
are dimmed to a darker red, so an untouched binary stands out from one that is
barely underway. Colour is emitted only when stdout is a terminal, and setting
`NO_COLOR` turns it off, so redirected or piped output stays plain.

Progress is computed by `objdiff-cli`, which is looked up on `PATH` and then in
the project's `tools/` directory; without it the rest of the build still runs.
Its full report — per unit, per section and per symbol — is saved,
pretty-printed, to `out/report.json`. A function must also refer to the same
names as the original to reach 100%: a call to the wrong function, or to one the
CSV names differently, counts against it. Open the project in the objdiff GUI
(`objdiff.json` is generated for you) for instruction-level diffs of any
function.

## Development

The tests build small synthetic games end to end. They need `arm-none-eabi-gcc`,
which stands in for armcc, and `objdiff-cli` (on PATH, or named by
`OBJDIFF_CLI`):

```bash
python -m unittest discover tests
```

Changes are also checked by building a real project before and after and
comparing the outputs. Linting is configured in
`pyproject.toml`:

```bash
pip install ruff pylint
```

```bash
ruff check 3dsd
```

```bash
pylint 3dsd
```

Both are expected to pass cleanly. Problems with a project's own inputs — a
missing directory, a bad `config.yaml` entry, a compiler that reports the wrong
version — are raised as `PipelineError` and printed as a one-line error
rather than a traceback.

