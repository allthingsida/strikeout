# Introduction

StrikeOut is an plugin for the Hex-Rays Decompiler. It allows you to delete (hide) statements from the AST, thus simplifying the pseudocode output.
This is a useful scenario when you are dealing with lots of junk code or code that don't necessarily increase your understanding of the pseudocode.

## Features:

- Delete a statement and its children
- Patch a statement (with NOP) and its children (x86 arch. only)
- Persistence
- Undo support
- Patch code (in the disassembly) view with NOPs

# Building

StrikeOut uses [libidacpp](https://github.com/allthingsida/libidacpp) and is built using [ida-cmake](https://github.com/allthingsida/ida-cmake).

```bash
cmake -B build
cmake --build build --config Release
```

Supported IDA SDK versions: **9.2, 9.3, 9.4, 9.5**.

# Installation

Prebuilt binaries are on the [releases page](https://github.com/allthingsida/strikeout/releases): one `strikeout-ida<version>.zip` per IDA version, installable through the IDA Plugin Manager (`hcli plugin install <zip>`). Each zip contains Windows x64, Linux x64 and macOS (universal) builds.

The zips also carry native ARM64 builds for Windows and Linux (`strikeout_aarch64.dll` / `strikeout_aarch64.so`). The Plugin Manager does not install those automatically yet, so on Windows/Linux ARM64 copy the file to `$IDAUSR/plugins/strikeout/` and rename it to `strikeout.dll` / `strikeout.so`.

# Use cases

- Patching out the disassembly from the pseudocode window
- Cleaning up ugly / 'useless' pseudocode lines

- Manually cleaning opaque predicates from the pseudocode window

![Cleaning opaque predicates](_rsrc/clean.gif)

- Patching the disassembly code with NOPs

![NOP patchs](_rsrc/patch-code.gif)

- Moving disassembly lines up or down
![Move lines](_rsrc/move-lines.gif)

Use at your own risk. This feature is experimental and does not properly relocate instructions. It only copies their bytes.

# License

Human-Origin Source License v1.0 (source-available) — see [LICENSE](LICENSE) and the per-file
`SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0` headers. Copyright (c) 2019-2026 Elias
Bachaalany.