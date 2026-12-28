# CHANGELOG
All releases are documented in this file.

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
- All 79 tests pass; deobfuscation output on the Kata CAD samples is unchanged.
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
