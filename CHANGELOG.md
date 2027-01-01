# CHANGELOG
All releases are documented in this file.

## [v7.0.7 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v7.0.6...v7.0.7)
> January 1, 2027
### :wrench: Changes:
- Cleaner: obfuscator methods whose call sites were already stripped are now deleted instead of kept. `MethodCallRemover` left the stale method operand on NOPed calls, so the keep-referenced scan counted dead calls as live references; the operand is cleared and `Nop` instructions are skipped in the scan. On a .NET Reactor 6.5 WPF target the anti-debug listener methods and their resource are now fully removed.
- Anti-ILDASM: `SuppressIldasmAttribute` is stripped from the module, the assembly and members, so ILDasm opens the slayed output again.
- Method decryption: a body-table layout the tool cannot parse is now reported as a harmless warning instead of an error, so a second pass over an already slayed assembly completes cleanly (a leftover listener decrypter can still match the shape probe but holds no parseable table).
- All 128 tests pass.

## [v7.0.6 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v7.0.5...v7.0.6)
> January 1, 2027
### :wrench: Changes:
- Stack VM: handlers that resolve tokens inline (`Module.ResolveType` inside the handler itself, boxing the resolved member into the VM's object wrapper) are now classified as `ldtoken`. Virtualized methods that use them are devirtualized instead of failing with an unsupported opcode; `sizeof`-shaped handlers are still left unmapped.
- Dynamic decryption on WPF targets: framework assemblies (`PresentationFramework`, `PresentationCore`, `WindowsBase`, `System.Xaml` and related) are resolved while target code runs inside the tool, from the installed Windows Desktop shared framework or from a `winref` folder of reference assemblies next to the executable. Dynamic string decryption no longer fails on WPF targets.
- Both CLIs roll forward to a newer installed runtime (`LatestMajor`), so targets built for .NET 8 can load their decrypters on machines that only have the .NET 8 runtime.
- All 128 tests pass.

## [v7.0.5 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v7.0.4...v7.0.5)
> December 30, 2026
### :wrench: Changes:
- NecroBit: .NET Reactor 6.5 body tables are supported, including methods with exception handlers. `--static-only` restores them too, without running the target.
- Strings: the 6.5 string decrypter that is split over three methods is recognised, so `--static-only` decrypts strings on these builds.
- Control flow: 6.5 flattening is removed when several dispatchers share one mask value, when the state is kept in a struct field or stored through an address with a computed value, and when the `<Module>{guid}` constant holder has fewer than 100 fields. String keys that depended on the flattened state now resolve as well.
- Control flow: fixed methods that were restored with the wrong starting case. A mask seeded with a constant was replaced with 0; it is now only removed when it cancels.
- Control flow: flags tested by an exception filter (VB `On Error`) are no longer folded to a constant.
- Cleaner: types that are only referenced from attribute arguments are kept.
- Known limit: on some 7.x builds `--static-only` cannot restore a method with exception handlers; the log names it.
- All 128 tests pass; no regressions on 12 older samples.

## [v7.0.4 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v7.0.3...v7.0.4)
> December 29, 2026
### :wrench: Changes:
- Stack VM: builds that shuffle the opcode numbers without a flag byte are recognised by their operand kinds, and `ldarg`/`ldloc` handlers that index with the operand directly are identified.
- Control flow: runs again after devirtualization when the arithmetic fields are set by a virtualized initializer.
- Renamer: type arguments of attributes (`LicenseProvider(typeof(...))`) kept their old name when types had been removed, and the output threw `TypeLoadException`.
- All 116 tests pass; output for 11 older samples is unchanged.

## [v7.0.3 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v7.0.2...v7.0.3)
> December 28, 2026
### :wrench: Changes:
- Stack VM: corrected about 50 entries of the canonical opcode table, checked against the interpreter's own handlers. Wrong before: `ble` was restored as `bgt`, `bgt.un` as `bne.un`, `cgt` as a branch, `box` as `unbox.any`, `ldind.*` as `conv.*`, `initblk` as `cpblk`, and unsigned/unchecked variants were lost. Builds that shuffle the opcode numbers were only affected by the items below.
- Stack VM: local slots get their real type (structs, `out`/`ref` targets, generic results, caught exceptions) instead of `object`. This fixes restored methods that crashed or could not be loaded; the 18 application methods of the 6.9 sample now pass PEVerify.
- Stack VM: `castclass` and `constrained.` are restored; instance methods of structs and assemblies with a single virtualized method are found; stubs are matched by method token. Unresolvable tokens and strings are reported instead of written as null or empty.
- Register VM: fixed typed conversions, by-ref `uint`/`bool`/`char`/`float`/`double` arguments, instance methods, primitive and generic return values, 64-bit shift counts, and jumps out of `try` blocks.
- String recovery: fixed 64-bit shifts, 32-bit wrap-around of keys, and call sites reached by a jump.
- Embedded assemblies are always written next to the target (names with `..` or a drive are reduced to the file name, and a relative input path no longer means the drive root). Resources are only removed once they were dumped.
- Anti-tamper/anti-debug removal no longer touches methods with a return value it cannot replace.
- Constant byte-array strings with a non-constant byte are left alone instead of being folded to a wrong string.
- Type restoring: a parameter used as the object of a field access gets the type that owns the field, not the type of the field's value.
- Renamer: restoring properties no longer fails on a `get_X` method that returns nothing.
- GUI: "Unselect All" really turns renaming off (it turned it on); the CLI is found when the GUI is started from another folder; a failed run is reported as failed; the update check understands `v7.0.2` style tags; unexpected CLI output, empty logs and closing the window during a run no longer crash it.
- All 113 tests pass; deobfuscation results on existing samples are unchanged.

## [v7.0.2 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v7.0.1...v7.0.2)
> December 28, 2026
### :sparkles: New:
- Stack VM: support for builds that shuffle the opcode numbers. The meaning of every opcode is recovered from the interpreter's own handlers; an unrecognised one is reported, never guessed.
- Stack VM: address-of wrappers (`ldloca`/`ldarga`/`ldflda`/`ldsflda`), `stind` and `box` are classified from the wrapper classes' restored bodies (verified on a 6.9 build with 19/19 methods restored).
- Strings and embedded resources are now decrypted when their loader is virtualized and the VM interpreter is NecroBit encrypted. Works with `--static-only`.
### :wrench: Changes:
- Fixed method inlining dropping a call that a branch jumped to, which left methods with an invalid stack.
- Methods that only VM bytecode refers to are no longer deleted before devirtualization.
- Type restoring no longer takes many minutes on modules with tens of thousands of methods.
- All 79 tests pass; deobfuscation output on existing samples is unchanged.
## [v7.0.1 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v7.0.0...v7.0.1)
> December 20, 2026
### :wrench: Changes:
- Fixed false "NE stub" warning on property accessors with constant bodies (common in WPF view models).
- Anti-debug detection now recognises `Debugger.IsAttached` checks even when the anti-tamper initializer sweep blanks them first; the profile correctly reports `anti-debug` instead of warning that no check was found.
- All 74 tests pass; no change to deobfuscation output on existing samples.

## [v7.0.0.0 — NETReactorSlayer++](https://github.com/beograd011exe/NETReactorSlayerPlusPlus/compare/v6.0.0.0...v7.0.0.0)
> December 19, 2026
### :sparkles: New:
- Renamed the project to **NETReactorSlayer++** (binaries: `NETReactorSlayer++.CLI.exe`, `NETReactorSlayer++-x64.CLI.exe`, `NETReactorSlayer++.exe` GUI).
- .NET Reactor 7.7.2 register-VM devirtualizer: per-build randomized handler numbers, semantic opcode stream, per-build operand scrambling, byref/out and generic arguments, 64-bit/double ALU, switch jump tables, call-site/callback targets, and structured `try`/`catch`/`finally` (`ExEntry`, kind-7 `endfinally`).
- NecroBit 7.x body-table restore, including exception-handler methods recovered dynamically from the loaded module.
- RSA/DSA signature anti-tamper neutralisation (wrappers for `VerifyHash` / `VerifyData` / `VerifySignature`).
- Validated against maximal .NET Reactor **7.7.5.0** protection profiles (incl. the `TestApp_Secure` string-decrypter VM with identity operand permutation); register-VM runtime copies of 7.7.2 and 7.7.5.0 are shape-identical and reported as the 7.7.2 family.
- Exact 6.x version detection from resource decrypter signatures (`V69` ⇒ 6.9, `V6X` ⇒ 6.5).
- Version / protection profiling: one-line target profile summary and `--profile [FILE]` JSON report; versioned VM profiles (`semantic`, `copyD`, `copyE`).
- `--static-only` mode (never load or execute the target), `--force-rename`, `--keep-max-stack`, `--preserve-all`.
- GUI parity with every CLI option (devirtualizer, static-only, force-rename, profile report).
- Multi-target builds (`net48`, `netcoreapp3.1`, `net6.0`) and an xUnit test suite (73 tests).
### :wrench: Changes:
- Iterative control-flow flattening cleanup (de4dot blocks + state/constant folding to a fixpoint).
- Dynamic string decryption with chained key folding and stack-trace patching.
- Verifier-clean devirtualized IL (return casts, int32 shift counts).
- ASCII logo now reports supported .NET Reactor versions 6.0 – 7.7.2.

## [v6.0.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v6.0.0.0..v5.0.0.0)
> October 6, 2022
### :wrench: Changes:
Bug fixes and stability improvements.
### :sparkles: New:
- Support .NET Reactor v6.9.
- Multi-Platform support.

## [v5.0.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v5.0.0.0-rc1..v5.0.0.0)
> September 28, 2022
### :wrench: Changes:
Bug fixes and stability improvements.
### :sparkles: New:
- Rename obfuscated symbols name.
- Restore the type of fields & parameters that have had their type turned into object.
- Support both static & dynamic control flow deobfuscation.
- Support both static & dynamic string decryption.

## [v5.0.0.0-rc1](https://github.com/SychicBoy/NETReactorSlayer/compare/v4.0.0.0...v5.0.0.0-rc1)
> September 26, 2022
### :wrench: Changes:
Bug fixes and stability improvements.
### :sparkles: New:
- Rename obfuscated symbols name.
- Restore the type of fields & parameters that have had their type turned into object.
- Support both static & dynamic control flow deobfuscation.
- Support both static & dynamic string decryption.

## [v4.0.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v3.1.0.0-rc1...v4.0.0.0)
> May 07, 2022
### :wrench: Changes:
- Improve & Fix Control Flow Deobfuscator.
- Improve & Fix Token Decrypter.
- Improve & Fix Cleaner.
- Fix Boolean Decrypter.
### :sparkles: New:
- Remove strong name removal protection.

## [v3.1.0.0 RC1](https://github.com/SychicBoy/NETReactorSlayer/compare/v3.0.0.0...v3.1.0.0-rc1)
> April 10, 2022
### :wrench: Changes:
- Improve Control Flow Deobfuscator.
- Improve & Fix Cleaner.
### :sparkles: New:
- Added Boolean Decrypter.

## [v3.0.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v2.1.0.0...v3.0.0.0)
> April 06, 2022
### :wrench: Changes:
- Updated to .NET Framework 4.8.
- Improved Control Flow Deobfuscator (Now it's static and provides better results).
- Improved Cleaner [`#6`](https://github.com/SychicBoy/NETReactorSlayer/issues/6).
- Fix [`#5`](https://github.com/SychicBoy/NETReactorSlayer/issues/5) & [`#10`](https://github.com/SychicBoy/NETReactorSlayer/issues/10).
- Some Bug Fixes & Improvements.
### :sparkles: New:
- Unhide Assembly Actual Entry Point.
- Added GUI.
- Added Costura.Fody De-compressor.
- Remove NOP Instructions.

## [v2.1.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v2.0.0.0...v2.1.0.0)
> November 22, 2021
### :wrench: Changes:
- Fixed [`#4`](https://github.com/SychicBoy/NETReactorSlayer/issues/4).
### :sparkles: New:
- Added token decrypter [`#3`](https://github.com/SychicBoy/NETReactorSlayer/issues/3).

## [v2.0.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v1.2.0.0...v2.0.0.0)
> November 21, 2021
### :wrench: Changes:
- Fixed an issue with dumping embedded assemblies on .NET Reactor v6.8.0.0.

## [v1.2.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v1.1.0.1...v1.2.0.0)
> November 16, 2021
### :wrench: Changes:
- Removed unnecessary metadata options on Save function.

## [v1.1.0.1](https://github.com/SychicBoy/NETReactorSlayer/compare/v1.1.0.0...v1.1.0.1)
> October 10, 2021
### :wrench: Changes:
- Fixed an issue where importing null methods while fixing proxies calls.
- Fixed an issue where failed to find decryption method on some obfuscated assemblies.


## [v1.1.0.0](https://github.com/SychicBoy/NETReactorSlayer/compare/v1.0.0.0...v1.1.0.0)
> October 09, 2021
### :wrench: Changes:
- Fixed issues with DLL files.

## v1.0.0.0
> October 04, 2021
