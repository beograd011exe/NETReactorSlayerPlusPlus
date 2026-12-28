<p align="center">
  <img alt="NETReactorSlayer++ Logo" src="./Images/Logo-Dark.png#gh-dark-mode-only" width="1000" />
   <img alt="NETReactorSlayer++ Logo" src="./Images/Logo-Light.png#gh-light-mode-only" width="1000" />
</p>

# .NETReactorSlayer++ <br /> <a href="https://github.com/beograd011exe/NETReactorSlayerPlusPlus/actions"> <img src="https://github.com/beograd011exe/NETReactorSlayerPlusPlus/actions/workflows/build.yml/badge.svg"></img> <a href="https://github.com/beograd011exe/NETReactorSlayerPlusPlus/actions"> <img src="https://github.com/beograd011exe/NETReactorSlayerPlusPlus/actions/workflows/codeql-analysis.yml/badge.svg"></img> </a> </a> <a href="https://github.com/beograd011exe/NETReactorSlayerPlusPlus/releases/latest"> <img src="https://img.shields.io/github/v/release/beograd011exe/NETReactorSlayerPlusPlus"></img> </a> <a href="#"> <img src="https://img.shields.io/github/downloads/beograd011exe/NETReactorSlayerPlusPlus/total"></img> </a> <a href="#license"> <img src="https://img.shields.io/github/license/beograd011exe/NETReactorSlayerPlusPlus"></img> </a> <a href="https://github.com/beograd011exe/NETReactorSlayerPlusPlus/commits/master"> <img src="https://img.shields.io/github/last-commit/beograd011exe/NETReactorSlayerPlusPlus"></img> </a>

NETReactorSlayer++ is an open source (GPLv3) deobfuscator and unpacker for [Eziriz .NET Reactor](https://www.eziriz.com/reactor_download.htm) — an enhanced fork of [NETReactorSlayer](https://github.com/SychicBoy/NETReactorSlayer) by SychicBoy / CodeStrikers.org.

It modernises the deobfuscator and adds full support for **.NET Reactor 7.7.2 and 7.7.5.0**, including their **register-based code-virtualization VM**, **NecroBit 7.x** encrypted method bodies, RSA anti-tamper, and a **version / protection profiler** that reports what a protected assembly was built with. All changes are GPLv3-compatible and the original copyright notices are preserved.

<br />

<h2 align="center">Preview</h2>

GUI             |  CLI
:-------------------------:|:-------------------------:
<img src="https://user-images.githubusercontent.com/53654076/194274327-cafb86fd-05f3-4320-9c55-83980665ada4.png" width="700">  |  <img src="https://user-images.githubusercontent.com/53654076/194274522-c8fa222d-624c-44c1-954e-6d7659259167.png" width="700">

---

## Table of contents

- [Coverage](#coverage)
- [How it works](#how-it-works)
- [Version / protection profiling](#version--protection-profiling)
- [Usage (CLI)](#usage-cli)
- [Usage (GUI)](#usage-gui)
- [Building from source](#building-from-source)
- [Tests](#tests)
- [Repository layout](#repository-layout)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Binaries / documentation](#binaries--documentation)
- [Contribution / donation](#contribution--donation)
- [Credits](#credits)
- [License](#license)

---

## Coverage

### .NET Reactor versions

| Generation | What is supported |
|---|---|
| **7.7.2 / 7.7.5.0** | Register-based VM devirtualization, NecroBit 7.x body table (incl. exception-handler methods), RSA signature anti-tamper, string decryption (static + dynamic), resource decryption, control-flow flattening, proxy calls / hidden calls, token obfuscation, renaming. |
| **7.x** | NecroBit 7.x bodies, anti-tamper, string/resource/proxy/token/control-flow passes. |
| **6.x** | Legacy stack-VM devirtualizer, NecroBit (native body path), encrypted resources/strings, proxy calls, control flow, token decryption, boolean decryption. |

### Protection features handled

| Feature | What the slayer does |
|---|---|
| **Code virtualization (7.7.2 / 7.7.5.0 register VM)** | Dumps the VM programs from the running runtime, decodes the per-instruction keystream offline, and translates each virtualized method back to IL. Handles per-build randomized handler numbers, the plaintext semantic opcode stream, per-build operand scrambling, `int`/`long`/`ulong`/`double` arguments, byref/out parameters, generic methods with hidden arguments, jump-table switches, call sites/callbacks, and structured `try`/`catch`/`finally` handlers. |
| **Code virtualization (6.x stack VM)** | Parses the embedded VM module and restores virtualized method bodies. Builds that shuffle their opcode numbers are mapped by classifying the interpreter's own handlers; an unrecognised opcode fails that method instead of being guessed. |
| **NecroBit** | Restores encrypted method bodies from the body table (`DumpedMethodsRestorer`). 7.x builds with exception-handler methods are recovered dynamically from the loaded module. Native-code initializers are neutralised. |
| **Anti-tamper / anti-debug** | Blanks the anti-tamper check and its native initializers; neutralises RSA/DSA signature gates (`VerifyHash` / `VerifyData` / `VerifySignature` wrappers) used by `virtualization_protect_other_features`. |
| **String encryption** | Static decryption of the encrypted string resource (V37/V38 layouts) plus a dynamic fallback that invokes the embedded decrypter (with a stack-trace patch for NE's stack-walk guard). Handles chained key derivation. |
| **Resource encryption** | Decrypts and decompresses the embedded resource payload (Brotli/Deflate variants). |
| **Hide method calls / proxies** | Restores proxied calls to their real targets. |
| **Control-flow obfuscation** | de4dot block-level control-flow cleanup, NET Reactor flattening-base neutralisation, address-taken state-local normalisation, arithmetic/constant folding, state-variable propagation, to a fixpoint. |
| **Metadata tokens** | Resolves `ldtoken`-style obfuscated metadata tokens. |
| **Boolean encryption** | Decrypts boolean constants. |
| **Embedded assemblies** | Dumps embedded/merged assemblies and Costura.Fody payloads. |
| **Native EXE stub** | Unpacks the native stub back to a managed PE when the file is not directly loadable. |
| **Renaming / cleanup** | Removes obfuscator types/calls/junk, restores types where possible, and renames obfuscated symbols (with a WPF/BAML safety guard). |

### Pipeline

Stages run in this order (each can be disabled individually):

```
CodeVirtualization (6.x VM) -> MethodDecrypter (NecroBit) -> RegisterVmDevirtualizer (7.7.2/7.7.5 VM)
-> ControlFlowDeobfuscator -> AntiManipulationPatcher -> MethodInliner -> ProxyCallFixer
-> StringDecrypter -> ResourceResolver -> AssemblyResolver -> CosturaDumper
-> TokenDeobfuscator -> BooleanDecrypter -> MethodInliner -> StrongNamePatcher
-> TypeRestorer -> Cleaner -> SymbolRenamer
```

Devirtualization runs first so every later pass (strings, control flow, cleanup, renaming) sees ordinary IL.

Both 7.7.2 and 7.7.5.0 were validated with maximal protection profiles (NecroBit 7.x body table, virtualization of other features, massive control flow, encrypted strings/resources, hidden calls, unprintable naming). The 7.7.5.0 sample `TestApp_Secure` includes a string-decrypter VM with an identity operand permutation and no handler-map coverage; it is handled by the semantic opcode path.

---

## How it works

### Register-VM devirtualization (NET Reactor 7.7.2 / 7.7.5.0)

NET Reactor 7.7.2 and 7.7.5.0 replace a protected method body with a stub that calls its own obfuscated runtime. That runtime embeds one **VM program per virtualized method**, kept in an encrypted/encoded instruction stream plus metadata tables (registers, object slots, constants, call sites, targets, callbacks, jump tables, exception table, keys).

The devirtualizer (`NETReactorSlayer.Core/Virtualization/RegVm/`):

1. **Dumps the programs at runtime** (`RegVmLoader`). A patched temporary copy of the assembly is loaded in-process so the wipe of the plaintext instruction stream and the RSA check are skipped; the VM contexts are then read via reflection by metadata shape (no obfuscated names are relied on).
2. **Decodes the instruction stream offline** (`RegVmDecoder`): reseed flag, rolling key, per-instruction key, operand un-XOR and opcode un-scramble, branch kinds/targets (including keyed switch tables), and ALU selector words.
3. **Selects the versioned runtime profile** (`RegVmRoleMap.Match`): per-build handler numbers are mapped to semantic roles through a profile descriptor (`semantic`, `copyD`, `copyE`). For fresh builds the plaintext semantic stream is used and the per-build operand slot scramble is recovered by scoring all 24 permutations against the encoded stream.
4. **Translates to IL** (`RegVmTranslator`): registers become a `long[]`, object slots an `object[]`; VM branches become real IL branches; ALU meta-ops, 64-bit/double operations, conversions, array helpers, call sites, callbacks and the structured exception layout (`ExEntry` markers, kind-7 `endfinally`, catch frames and exception slots from the VM's own exception table) are emitted as plain IL.

Unrecoverable methods are reported with their tokens so the remaining attack surface is visible.

### NecroBit (7.x)

7.x stores method bodies in an encrypted two-section table: plain `(rva, size, data)` full bodies / signature patches, and encrypted-header IL bodies keyed by IL-code RVA. The restorer rebuilds every body with `DumpedMethodsRestorer`. Methods with exception handlers have their handler table dropped from the resource; their complete body is recovered from the loaded module and re-serialised (header + IL + fat EH section) before restoring.

### String decryption

`StringDecrypter` first tries the static encrypted-resource path (V37/V38). If that does not apply it folds call-site keys to constants (NET Reactor derives each key from the previous decrypted string's length), invokes the embedded `string X(int)` decrypter through reflection and inlines the result. A Harmony postfix patches `StackFrame.GetMethod` so NET Reactor's stack-walk guard sees the decrypter itself.

---

## Version / protection profiling

Every run ends with a one-line profile summary of the analysed target, and `--profile` writes the same data as JSON:

```
[INFO] Target profile: .NET Reactor 7.7.2 | register VM: semantic opcodes (operand order DCAB),
       11 program(s), 11 method(s) restored | NecroBit: 7.x body table, 47 body(ies) restored |
       features: code-virtualization (register VM), necrobit, anti-tamper, rsa-signature-check,
       control-flow, string-encryption, hide-calls/proxy, token-obfuscation, renaming
[INFO] Profile report saved to: sample_profile.json
```

The report records:

- target path / size / SHA-256, static-only and native-stub flags
- detected **.NET Reactor generation** (`7.7.2`, `7.x`, `6.9`, `6.5`, `6.x`, `unknown`): register-VM runtime copies identify the 7.7.2/7.7.5 family (the runtime copy is shape-identical in 7.7.5.0, so the profile reports `7.7.2`); the 7.x body table identifies 7.x; for legacy NecroBit the **resource decrypter signature** is used — `V69` IL ⇒ 6.9, `V6X` ⇒ 6.5; if neither can be pinned the family is reported as `6.x`.
- **register VM** profile: kind (`semantic`, `copyD`, `copyE`), operand order (`CABD`, `DCAB`, …), program count, methods restored / failed
- **stack VM** detection and restored count
- **NecroBit** generation (`7.x body table` / `legacy native`) and restored body count
- **feature flags**: anti-tamper, anti-debug, RSA signature check, native initializers, control-flow, string encryption (+ count), resource encryption, proxy calls (+ count), token obfuscation, renaming, inlined methods

Example JSON (`--profile report.json`):

```json
{
  "tool": "NETReactorSlayer++",
  "target_path": "C:\\samples\\sample.exe",
  "target_file": "sample.exe",
  "target_size": 324608,
  "target_sha256": "6940b1ce9dce20e549e3acec840fbb797d9950d9e19d75b581a352d97dafe1ff",
  "static_only": false,
  "native_stub": false,
  "reactor_version": "7.7.2",
  "register_vm": {
    "detected": true,
    "kind": "semantic",
    "label": "semantic opcodes (operand order DCAB)",
    "operand_order": "DCAB",
    "programs": 11,
    "methods_restored": 11,
    "methods_failed": 0
  },
  "stack_vm": { "detected": false, "methods_restored": 0 },
  "necrobit": { "detected": true, "generation": "7.x body table", "bodies_restored": 47 },
  "features": {
    "anti_tamper": true,
    "anti_debug": false,
    "rsa_signature_check": true,
    "native_initializers": 2,
    "control_flow": true,
    "string_encryption": true,
    "strings_decrypted": 56,
    "resource_encryption": false,
    "proxy_calls": true,
    "proxy_calls_fixed": 134,
    "token_obfuscation": true,
    "renaming": true,
    "methods_inlined": 4
  }
}
```

The built-in VM profiles are versioned descriptors (`semantic`, `copyD`, `copyE`); new runtime copies can be added as new profile entries without touching the translator.

---

## Usage (CLI)

```
NETReactorSlayer++ <AssemblyPath> [Options]
```

Binaries are produced for `net48`, `net6.0` and `netcoreapp3.1` (plus x64 builds).

### Options

| Option | Default | Description |
|---|---|---|
| `--dec-methods BOOL` | True | Decrypt NecroBit method bodies. |
| `--devirt BOOL` | True | Restore code-virtualized (VM) method bodies (6.x stack VM and 7.7.2 / 7.7.5.0 register VM). |
| `--fix-proxy BOOL` | True | Fix proxied / hidden calls. |
| `--dec-strings BOOL` | True | Decrypt strings (static resource + dynamic fallback). |
| `--dec-rsrc BOOL` | True | Decrypt assembly resources. |
| `--dec-bools BOOL` | True | Decrypt boolean constants. |
| `--deob-cflow BOOL` | True | Deobfuscate control flow. |
| `--deob-tokens BOOL` | True | Deobfuscate metadata tokens. |
| `--dump-asm BOOL` | True | Dump embedded assemblies. |
| `--dump-costura BOOL` | True | Dump Costura.Fody-embedded assemblies. |
| `--inline-methods BOOL` | True | Inline short methods. |
| `--rem-antis BOOL` | True | Remove anti-tamper & anti-debugger checks (incl. RSA signature gates). |
| `--rem-sn BOOL` | True | Remove strong-name removal protection. |
| `--rem-calls BOOL` | True | Remove calls to obfuscator methods. |
| `--rem-junks BOOL` | True | Remove junk types, methods, fields, etc. |
| `--rename FLAGS` | all flags | Rename `n`(amespaces), `t`(ypes), `m`(ethods), `p`(rops), `e`(vents), `f`(ields). |
| `--rename-short BOOL` | False | Use short names when renaming. |
| `--dont-rename BOOL` | False | Don't rename classes, methods, etc. |
| `--keep-types BOOL` | False | Keep obfuscator types, methods, fields, etc. |
| `--preserve-all BOOL` | False | Preserve all metadata tokens. |
| `--keep-max-stack BOOL` | False | Keep the old max-stack value. |
| `--no-pause BOOL` | False | Close the CLI immediately after deobfuscation. |
| `--static-only BOOL` | False | Never load or run target code; disables dynamic fallbacks. |
| `--force-rename BOOL` | False | Rename even when WPF/BAML resources are present. |
| `--profile [FILE]` | off | Write the JSON version/protection profile (default `<name>_profile.json`). |

`BOOL` is optional: a bare flag means `True`.

### Examples

```bat
:: default run (writes sample_Slayed.exe next to the input)
NETReactorSlayer++.CLI.exe sample.exe

:: non-interactive run + JSON profile report
NETReactorSlayer++.CLI.exe sample.exe --no-pause --profile report.json

:: static-only analysis (never loads or executes the target)
NETReactorSlayer++.CLI.exe sample.exe --no-pause --static-only --profile report.json

:: keep metadata tokens and skip renaming
NETReactorSlayer++.CLI.exe sample.exe --dont-rename --preserve-all --no-pause
```

Exit codes: `0` success, `1` load/save failure, `2` no input given.

### Static-only vs dynamic mode

By default the slayer loads the target assembly for dynamic fallbacks: dumping register-VM programs, recovering NecroBit exception-handler bodies, and dynamic string decryption. Use `--static-only` on untrusted samples to disable all code loading; VM devirtualization and dynamic fallbacks are skipped, and the affected methods are reported.

### Diagnostics (environment variables)

| Variable | Effect |
|---|---|
| `NE_DEBUG_VM=1` | Print register-VM program info, profiles and errors. |
| `NE_DEBUG_VM=2` | Also dump decoded VM instructions, exception tables and operand permutations. |
| `NE_SKIP_REGVM=1` | Skip the register-VM stage (triage / comparison). |
| `NE_DEBUG_NB=1` | Print NecroBit body-table parsing and EH recovery details. |
| `NE_DEBUG_STR=1` | Print details for failed dynamic string decryptions. |

---

## Usage (GUI)

`NETReactorSlayer++.exe` provides a Windows GUI over the same core and options: drag & drop an assembly, toggle the pipeline stages and start deobfuscation. All CLI switches are exposed as checkboxes, including the devirtualizer (`--devirt`), `--static-only`, `--force-rename` and the profile report (`--profile`, writes `<name>_profile.json` next to the input). The GUI runs the matching CLI (`NETReactorSlayer++.CLI.exe` / `NETReactorSlayer++-x64.CLI.exe`) from its own folder and streams its log, including the version/protection profile summary.

---

## Building from source

Requirements: .NET SDK (tested with .NET 10 SDK / C# latest; the projects multi-target `net48`, `netcoreapp3.1` and `net6.0`).

```bat
dotnet build NETReactorSlayer.sln -c Release
```

Outputs:

- `src/bin/Release/net6.0/NETReactorSlayer++.CLI.exe` (cross-platform .NET 6)
- `src/bin/Release/net48/NETReactorSlayer++.CLI.exe` (.NET Framework 4.8 — recommended for .NET Framework targets, where dynamic string decryption relies on Framework stack-walk semantics)
- `src/bin/Release/net6.0/NETReactorSlayer++-x64.CLI.exe` and `net48` x64 build
- `src/bin/Release/net48/NETReactorSlayer++.exe` (Windows GUI)

---

## Tests

```bat
dotnet test NETReactorSlayer.Tests -c Release
```

73 unit tests cover register-VM decoding/translation (including structured exception handlers and jump-table keying), NecroBit 7.x parsing, RSA anti-tamper neutralisation, control-flow/constant folding, boolean decryption, payload decompression, type restoration and protection profiling.

---

## Repository layout

The project folders and namespaces keep their historical `NETReactorSlayer.*` names for compatibility; the built binaries are named `NETReactorSlayer++.CLI.exe`, `NETReactorSlayer++-x64.CLI.exe` and `NETReactorSlayer++.exe`.

```
src/
  NETReactorSlayer.Core/            core deobfuscation engine
    Stages/                         pipeline stages (18 stages, see above)
    Virtualization/RegVm/           7.7.2 / 7.7.5.0 register-VM loader, decoder, role profiles, translator
    Profiling/                      ProtectionProfile (version / feature report)
    Helper/                         dnlib helpers, string/resource decrypters, NecroBit parsing, ...
  NETReactorSlayer.CLI/             console front-end
  NETReactorSlayer-x64.CLI/         x64 console front-end
  NETReactorSlayer.GUI/             Windows GUI
  NETReactorSlayer.De4dot/          de4dot block/renamer engine
  NETReactorSlayer.Tests/           xUnit test suite
```

---

## Troubleshooting

- **Some virtualized methods remain**: the slayer lists their tokens at the end of the run. This happens for VM layouts that are not supported yet or for methods left as stubs on purpose; the rest of the assembly is still processed.
- **WPF/BAML renaming skipped**: the renamer refuses to rename when BAML resources are present so XAML bindings keep working. Pass `--force-rename` to override.
- **Dynamic string decryption fails**: try the `net48` CLI for .NET Framework targets; use `NE_DEBUG_STR=1` for details.
- **Native EXE stub**: the native stub is unpacked automatically; `--static-only` still works after unpacking.
- **Bitness / runtime mismatch**: use the x64 CLI (or the net48 build for .NET Framework targets).

---

## Limitations

- The deobfuscator is a best-effort recovery tool: devirtualized IL is semantically equivalent but not identical to the original source; control-flow flattening cleanup and renaming are heuristic.
- Newer or custom .NET Reactor builds can introduce new VM runtime copies; use `--profile` to see the detected profile and add a new versioned profile if a build is not recognised.
- Only IL-only and native-stub PE assemblies are supported; mixed-mode/C++ assemblies are out of scope.
- This tool is intended for security research, malware analysis and interoperability testing on assemblies you are allowed to analyse. Respect the license of any software you process.

---

## Binaries / documentation

Get the latest stable version from [GitHub releases](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/releases/latest).  
Full build history and CI artifacts are available on the [Actions page](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/actions).

## Contribution / donation

Want to contribute to this project? Feel free to open a [pull request](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/pulls).

<a href="https://codestrikers.sellix.io/"> <img src="https://user-images.githubusercontent.com/53654076/192194815-94455dd4-5a6d-4764-877e-f51c65da7d8c.png" width="200"></img> </a>

## Credits

NETReactorSlayer++ stands on the work of others. In particular:

- **Original project**: [NETReactorSlayer](https://github.com/SychicBoy/NETReactorSlayer) by SychicBoy / [CodeStrikers.org](https://www.codestrikers.org) —GPLv3; all original copyright notices are preserved.
- **Fixed12 fork** (`NETReactorSlayer-6.4.0.0_Fixed12`) — `DecrypterV5` (NE trial-build resource layout), variable header-int count for newer method-body layouts, and decryption hardening (ported/rewritten for safety).
- **Upstream PRs**: [#90](https://github.com/SychicBoy/NETReactorSlayer/pull/90) (new NE resource-decrypter pattern, `V69` signature), [#96](https://github.com/SychicBoy/NETReactorSlayer/pull/96) (resource decrypters split into separate files), [#109](https://github.com/SychicBoy/NETReactorSlayer/pull/109) (decryption hardening; only the source edits were taken, not the repo layout changes).
- [dnlib](https://github.com/0xd4d/dnlib) — .NET metadata/PE reading and writing.
- [de4dot.blocks](https://github.com/de4dot/de4dot/tree/master/de4dot.blocks) — block-level control-flow and string deobfuscation.
- [Harmony](https://github.com/pardeike/Harmony) — runtime patching for dynamic decryptors and VM dumping.
- Version-signature research and sample validation: beograd011exe (this fork).

## License

NETReactorSlayer++ is licensed under [GPLv3](https://www.gnu.org/licenses/gpl-3.0.en.html), inheriting the license of the original NETReactorSlayer project.
