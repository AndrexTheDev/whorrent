#!/usr/bin/env python3
"""Turn a cargo log into GitHub check annotations.

The runner log cannot be downloaded from the sandbox, therefore the compiler
diagnostics are emitted as check annotations (one compact annotation per
error) so that they can be read through the GitHub API.
"""
import re
import sys

log_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/build.log"
title = sys.argv[2] if len(sys.argv) > 2 else "compiler"

with open(log_path, "r", errors="replace") as handle:
    lines = handle.read().splitlines()

errors = []
index = 0
pattern = re.compile(r"(error|warning)(\[E[0-9]+\])?:", re.IGNORECASE)
interesting = re.compile(r"(\[FAIL\]|\[PASS\]|panicked|failures:|FAILED)", re.IGNORECASE)
while index < len(lines):
    line = lines[index]
    if (pattern.search(line) or interesting.search(line)) and "could not compile" not in line:
        block = [line.strip()]
        cursor = index + 1
        while cursor < len(lines) and len(block) < 8:
            candidate = lines[cursor]
            if (pattern.search(candidate) or interesting.search(candidate)) and "could not compile" not in candidate:
                break
            stripped = candidate.strip()
            if stripped.startswith(
                (
                    "-->",
                    "help:",
                    "note:",
                    "Expected",
                    "Received",
                    "Locator:",
                    "Call log",
                    "- unexpected value",
                    "Timeout",
                    "browserType",
                    "waiting for",
                    "the console",
                    "boot error",
                    "console:",
                )
            ):
                block.append(stripped)
            cursor += 1
        errors.append(" | ".join(block))
    index += 1

seen = set()
unique = []
for error in errors:
    if error in seen:
        continue
    seen.add(error)
    unique.append(error)

for error in unique[:8]:
    safe = error.replace("%", "%25").replace("\r", "%0D")
    print(f"::error title={title}::{safe}")

if not unique:
    print(f"::error title={title}::no diagnostics found, see the log")
    for line in lines[-12:]:
        stripped = line.strip()
        if stripped:
            print(f"::error title={title}::{stripped}")
