#!/usr/bin/env python3
"""Check that the reader of the build log names the real problem.

The runner log cannot be downloaded from the sandbox, therefore the
diagnostics of a failed build are read from the log and are emitted as
check annotations.  A reader that drops the diagnostics of one of the
toolchains leaves the reader of the annotations with a build that failed
for no reason that can be seen, so the reader is proved here against a
log of every toolchain that the pipeline uses.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

READER = Path(__file__).resolve().parent / "emit-annotations.py"
WORKFLOW = Path(__file__).resolve().parent / "check-workflow.py"

KOTLIN_LOG = """
> Task :app:compileDebugKotlin
e: file:///home/runner/work/app/src/main/java/org/blackbox/app/ui/PrivacyScreen.kt:45:16 Unresolved reference: diagnosticsFailure
> Task :app:compileDebugUnitTestKotlin FAILED
FAILURE: Build failed with an exception.

* What went wrong:
Execution failed for task ':app:compileDebugUnitTestKotlin'.
> Compilation error. See log for more details

BUILD FAILED in 14s
"""

CARGO_LOG = """
error[E0308]: mismatched types
   --> core/crates/blackbox-core/src/ffi.rs:536:9
    |
536 |     unsafe {
    |     ^^^^^
help: remove the unnecessary `unsafe` block
"""

# A failing test of the core.  The place of the panic says where it
# happened and nothing about why, and the sentence under it is the
# message that the test wrote.  A reader that kept the place and dropped
# the message left a red run whose reason could not be read at all - the
# log of a job cannot be downloaded from the sandbox, so the annotation
# is the only account of a failure that a reader has.
PANIC_LOG = """\
running 2 tests
test engine::tests::a_published_content_is_found ... FAILED
thread 'engine::tests::a_published_content_is_found' (2680) panicked at core/crates/blackbox-core/src/engine.rs:2779:27:
the client does not resolve the published content: the content is not announced to the directory
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
failures:
    engine::tests::a_published_content_is_found
"""

# The parts of the log that the reader has to name.  Every one of them
# says something that a reader of the annotations needs.
EXPECTED = (
    "PrivacyScreen.kt:45:16 Unresolved reference: diagnosticsFailure",
    "Compilation error. See log for more details",
    "error[E0308]: mismatched types",
    "remove the unnecessary `unsafe` block",
    "the client does not resolve the published content",
)


def read(log_text, title, part=1, parts=1):
    """The annotations that the reader emits for the given log."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "build.log"
        path.write_text(log_text, encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable,
                str(READER),
                str(path),
                title,
                "--part",
                str(part),
                "--parts",
                str(parts),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    if result.returncode != 0:
        raise SystemExit(f"the reader failed: {result.stderr.strip()}")
    return result.stdout


def read_all(log_text, title, parts):
    """The annotations of every part of the given log."""
    return "".join(
        read(log_text, title, part, parts) for part in range(1, parts + 1)
    )


def main():
    failures = []
    annotations = (
        read(KOTLIN_LOG, "gradle")
        + read(CARGO_LOG, "compiler")
        + read(PANIC_LOG, "test")
    )
    for expected in EXPECTED:
        if expected not in annotations:
            failures.append(expected)

    # The reader must name the most telling diagnostic first: a reader
    # that only sees the summary of the build does not know what to
    # change.
    first = annotations.splitlines()[0] if annotations else ""
    if "PrivacyScreen.kt" not in first and "error[E0308]" not in first:
        failures.append(f"the first annotation does not name a cause: {first}")

    for failure in failures:
        print(f"the reader does not name: {failure}")
    if failures:
        raise SystemExit(1)
    print("the reader names the diagnostics of the three toolchains")

    # The runner keeps ten annotations for one step.  A log with more
    # problems than that must still show every one of them, in parts
    # that the pipeline publishes as steps of their own.
    many = "\n".join(
        f"error[E0308]: mismatched types in case {index}#\n"
        f"   --> core/crates/blackbox-core/src/bt/peer.rs:{index * 3}:9\n"
        "    |     ^^^ expected `u8`, found `&str`"
        for index in range(1, 26)
    )
    published = []
    for part in range(1, 5):
        annotations = [
            line
            for line in read(many, "compiler", part, 4).splitlines()
            if line.startswith("::error")
        ]
        if len(annotations) > 10:
            failures.append(f"part {part} holds {len(annotations)} annotations")
        published.extend(annotations)
    for index in range(1, 26):
        named = sum(1 for line in published if f"case {index}#" in line)
        if named != 1:
            failures.append(f"case {index} is named {named} times, not once")
    if failures:
        for failure in failures:
            print(f"the reader does not name: {failure}")
        raise SystemExit(1)
    print("the reader names every diagnostic of a log that has more than ten")


def check_workflow():
    """The workflow of the pipeline has to be able to start.

    A workflow file that the pipeline cannot read is not run at all:
    the run shows no job and no reason.  The reader of the log has to
    be found by every step that calls it, and every expression of the
    workflow has to be one that the pipeline can resolve.
    """
    with tempfile.TemporaryDirectory() as folder:
        broken = Path(folder) / "ci.yml"
        broken.write_text(
            "jobs:\n"
            "  core:\n"
            "    steps:\n"
            "      - name: Broken\n"
            "        run: |\n"
            "          status=${{PIPESTATUS[0]}}\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [sys.executable, str(WORKFLOW), str(broken)],
            capture_output=True,
            text=True,
            check=False,
        )
    if result.returncode == 0:
        raise SystemExit("the reader of the workflow accepts a workflow that cannot start")
    if "PIPESTATUS" not in result.stdout:
        raise SystemExit(f"the reader of the workflow does not name the expression: {result.stdout}")
    print("the reader of the workflow names the expression that the pipeline cannot read")


if __name__ == "__main__":
    check_workflow()
    main()
