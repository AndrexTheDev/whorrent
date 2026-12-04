#!/usr/bin/env python3
"""Turn a build log into GitHub check annotations.

The runner log cannot be downloaded from the sandbox, therefore the
compiler diagnostics are emitted as check annotations (one compact
annotation per error) so that they can be read through the GitHub API.

Three kinds of log are read:

* cargo writes `error[E0308]:` and `error:`,
* the Kotlin compiler writes `e: file:///...` and `w: file:///...`,
* Gradle writes a `What went wrong:` block that names the cause of the
  failure of a task.

The annotations are ordered by how much they say.  A diagnostic that
names a file and a line is worth more than the summary of the build,
and a summary that only says that the build failed is worth the least:
a reader who only sees the summary does not know what to change.
"""
import os
import re
import sys

log_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/build.log"
title = sys.argv[2] if len(sys.argv) > 2 else "compiler"

# The annotations of a step are limited: the runner keeps ten of them.
# A log that holds more problems than that would lose the ones that
# come last, and a reader that does not see them does not know what to
# change.  The reader therefore emits the diagnostics in parts, and the
# pipeline calls it once for every part.
part = 1
parts = 1
for index, argument in enumerate(sys.argv):
    if argument == "--part" and index + 1 < len(sys.argv):
        part = int(sys.argv[index + 1])
    if argument == "--parts" and index + 1 < len(sys.argv):
        parts = int(sys.argv[index + 1])
if part < 1 or parts < 1 or part > parts:
    raise SystemExit("the part of the diagnostics is not a part of them")

if not os.path.exists(log_path):
    # The log of a step that never ran is not there.  The reader says
    # so, instead of leaving the reader of the run with a step that
    # published nothing and failed for a reason that nobody can see.
    if part == 1:
        print(f"::error title={title}::there is no log at {log_path}")
    raise SystemExit(0)

with open(log_path, "r", errors="replace") as handle:
    lines = handle.read().splitlines()

# The kinds of diagnostics, with the weight of each one.  The weight
# decides the order of the annotations: the most telling one comes
# first.
CARGO = 90
KOTLIN = 100
KOTLIN_WARNING = 60
GRADLE = 80
# A failure of a test says which test failed: it is worth more than a
# warning of the compiler, which is often a warning that was there
# before.
FAILURE = 70
# The place where a test failed is worth more than the name of the
# test: the assertion that failed with it names the two values that
# were compared.
PANIC = 95
# A warning of the compiler is worth less than a failure: a build that
# fails because of a warning still says what the warning was.
CARGO_WARNING = 20
SUMMARY = 10

# A diagnostic of cargo starts the line or follows the place of the
# file and the line: "error[E0308]: ..." or "src/main.rs:12:5: error:
# ...".  The keyword has to be at the beginning of the line or behind a
# colon and a space: a path that ends in "error::Error" is not a
# diagnostic of the compiler.
cargo_pattern = re.compile(
    r"(?:^|:\s)(error|warning)(\[E[0-9]+\])?:", re.IGNORECASE
)
kotlin_pattern = re.compile(r"^([ew]): (\S+?):([0-9]+):([0-9]+)?\s*(.*)$")
gradle_marker = "What went wrong:"
# The failure of a test: the name of the test with the word FAILED, the
# list of the tests that failed, and the place where a test panicked.
# The word "failed" in the text of an assertion is not a failure of a
# test: "assertion `left == right` failed" names the values that were
# compared, and it is read as the continuation of the panic that is
# above it.
failed_pattern = re.compile(
    r"^(test\s+\S+\s+\.\.\.\s+FAILED|failures:|thread\s+.*panicked at)",
    re.IGNORECASE,
)

# The lines that continue a diagnostic.  They are the lines that the
# compiler or the build tool prints under the line that names the
# problem.
CONTINUATION = (
    "-->",
    "help:",
    "note:",
    "e: ",
    "w: ",
    "Expected",
    "Received",
    "called `Result::",
    "on an `Err` value",
    "assertion",
    "left:",
    "right:",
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


# The frames of a backtrace name the places that the program ran
# through: they are long, and they say less than the assertion that
# failed does.  A reader that has room for ten diagnostics learns
# more from the assertion than from the frames that led to it.
BACKTRACE = re.compile(r"^\d+:\s")


def block_at(index, limit=8):
    """The lines that continue the diagnostic that starts at the index."""
    block = []
    cursor = index + 1
    while cursor < len(lines) and len(block) < limit:
        candidate = lines[cursor]
        stripped = candidate.strip()
        if not stripped:
            break
        if BACKTRACE.match(stripped):
            # The frames of the backtrace are skipped, and the lines
            # that follow them are read again: the assertion of the
            # test is under them.
            cursor += 1
            continue
        if stripped.startswith("note: run with `RUST_BACKTRACE"):
            # The hint about the backtrace says nothing that the
            # assertion does not say already.
            cursor += 1
            continue
        if (
            stripped.startswith(CONTINUATION)
            or candidate.startswith((" ", "\t"))
            or " | " in candidate
        ):
            block.append(stripped)
            cursor += 1
            continue
        break
    return block


def panic_message(index):
    """The sentence that a panic carries: the line under its place."""
    cursor = index + 1
    while cursor < len(lines) and cursor <= index + 4:
        stripped = lines[cursor].strip()
        if not stripped:
            break
        if BACKTRACE.match(stripped) or stripped.startswith("note: run with"):
            cursor += 1
            continue
        if stripped.startswith(("failures:", "test ", "error:")):
            break
        return [stripped]
    return []


diagnostics = []
in_gradle = False
for index, line in enumerate(lines):
    stripped = line.strip()
    if gradle_marker in line:
        in_gradle = True
        diagnostics.append((GRADLE, index, stripped))
        continue

    # The indentation of a line is not part of its diagnostic: a test
    # runner indents the block of a failure, and a reader that only
    # matched the beginning of the line lost the reason of the failure
    # that the block named.
    kotlin = kotlin_pattern.match(stripped)
    if kotlin:
        # The Kotlin compiler names the file, the line and the column of
        # the problem: the whole line is the diagnostic.
        weight = KOTLIN if kotlin.group(1) == "e" else KOTLIN_WARNING
        diagnostics.append((weight, index, stripped))
        continue

    cargo = cargo_pattern.search(stripped)
    if cargo and "could not compile" not in line:
        # A warning and an error are not worth the same: the reader
        # wants to see the failure of the build first.
        kind = cargo.group(1).lower()
        weight = CARGO if kind == "error" else CARGO_WARNING
        diagnostics.append((weight, index, stripped))
        continue

    if failed_pattern.search(stripped):
        # The place where a test failed and the assertion that failed
        # with it say more than the name of the test: the reader of the
        # run has to see what the test compared.
        weight = PANIC if "panicked at" in line else FAILURE
        diagnostics.append((weight, index, stripped))
        continue

    if in_gradle and stripped:
        # The cause of the failure of a task is printed under the marker
        # as an indented list.
        diagnostics.append((GRADLE, index, stripped))
        continue

    if in_gradle and not stripped:
        # The list of causes ends with an empty line.
        in_gradle = False

# The blocks of the diagnostics are built after the scan, so that the
# continuation of a diagnostic is not turned into a diagnostic of its
# own.
blocks = []
for weight, index, head in diagnostics:
    block = [head]
    if weight == PANIC:
        # The message of a panic is the line under the place where it
        # happened: "thread 'x' panicked at src/a.rs:12:5:" says nothing
        # on its own, and the line that follows it says what went wrong.
        # It is a plain sentence without a prefix, so the filter of the
        # continuation lines does not apply here.
        block.extend(panic_message(index))
    elif weight in (CARGO, CARGO_WARNING, KOTLIN, FAILURE):
        block.extend(block_at(index))
    blocks.append((weight, index, " | ".join(block)))

# The first one of a repeated diagnostic is the one that is kept: the
# build tools print the same problem more than once when they retry.
seen = set()
unique = []
for weight, index, block in blocks:
    if block in seen:
        continue
    seen.add(block)
    unique.append((weight, index, block))

unique.sort(key=lambda entry: (-entry[0], entry[1]))

# Every part of the reader holds ten diagnostics: that is the number
# that the runner keeps for one step.
per_part = 10
start = (part - 1) * per_part
chosen = unique[start:start + per_part]

for weight, index, block in chosen:
    safe = block.replace("%", "%25").replace("\r", "%0D")
    print(f"::error title={title}::{safe}")

if not unique and part == 1:
    # The reader did not find a diagnostic: the last lines of the log
    # are published instead, so that the reader of the run sees
    # something.  Only the first part publishes them: the other parts
    # would publish the same lines again.
    print(f"::error title={title}::no diagnostics found, see the log")
    for line in lines[-10:]:
        stripped = line.strip()
        if stripped:
            print(f"::error title={title}::{stripped}")
