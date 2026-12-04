# WT Offset Dumper

A standalone Windows x64 offset analysis utility written in C++20 for War Thunder.

**If you liked this, pls give it a STAR!**

<div align="center"><img src="docs/screenshots/main-preview.png" width="100%" alt="WT Offset Dumper console preview" /></div>

## Overview

The tool analyzes a local PE image using its embedded signature bank, identifies the input build by SHA-256, and exports structured analysis results. Optional live validation uses read-only process access. It does not write to the target process.

## Project

- C++20 native console application.
- Embedded, version-aware signature bank.
- SHA-256 build identification and exact-build reference handling.
- Structured CSV, JSON, C++ header and text reports.
- Built-in self-test.

The embedded bank was prepared against version 2.61.0.37. Results depend on the input build; coverage on later versions is not guaranteed.

## Build

Requirements: Windows x64, Visual Studio 2026 with Desktop development with C++, MSVC v145 and Windows SDK.

Open `wt-offset-dumper.vcxproj` in Visual Studio and build **Release | x64**, or run:

```bat
build.cmd
```

The resulting executable is placed in `bin/Release/`.

## Project layout

```text
main.cpp                   Console application and analysis logic
pattern_bank.hpp           Embedded rule bank
wt-offset-dumper.vcxproj   Visual Studio project
build.cmd                  Build script
.gitignore                 Local build/output exclusions
```

The generated bank is included, so the separate internal bank-generation workflow is not required for compilation.

## Notes

This project is independent and is not affiliated with Gaijin Entertainment. No game executables, generated offset dumps, private development files or compiled binaries are included.
