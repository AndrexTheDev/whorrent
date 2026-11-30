#!/usr/bin/env python3
"""Check that the pipeline of the repository can start at all.

A workflow file that GitHub cannot read does not fail: it is not run
at all, and the run of the pipeline shows no job and no reason.  The
reader of the run sees a failure that no step of the pipeline names,
and the work of the session stops until somebody reads the file of the
workflow by hand.

The reason that GitHub refuses a workflow file is almost always an
expression that it cannot read.  An expression is written between two
pairs of braces, and the shell of a step writes its own variables
between braces as well: a step that wants the status of a pipeline
writes "${{PIPESTATUS[0]}}", and the pipeline reads that as an
expression that it has to resolve, and there is no such thing.

This check therefore reads every expression of every workflow file of
the repository and proves that it is one that the pipeline can
resolve.  An expression that names something that the pipeline does
not know is refused here, before the push, and not by the reader of
the run.
"""
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The things that a workflow file may name in an expression.  Every
# one of them is a context of the pipeline or a function of it.
CONTEXTS = (
    "github",
    "env",
    "job",
    "jobs",
    "steps",
    "runner",
    "secrets",
    "vars",
    "inputs",
    "needs",
    "matrix",
    "strategy",
    "hashFiles",
    "always",
    "success",
    "failure",
    "cancelled",
    "contains",
    "startsWith",
    "endsWith",
    "format",
    "join",
    "toJSON",
    "fromJSON",
    "github.event",
)

# The expression of a pipeline: everything between the braces, with
# the names that it uses.
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

# A name in an expression: a word, and the parts that follow it.
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]*")

# The script that a step calls: the word that names it, and the path
# that follows it.  The path may be between quotes, and it may hold an
# expression of the pipeline.
SCRIPT = re.compile(r"""python3\s+("[^"]*"|'[^']*'|\S+)""")


def expressions(text):
    """The expressions of a text, with the line that they are on."""
    for match in EXPRESSION.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        yield line, match.group(1).strip()


def known(expression):
    """Whether the pipeline can resolve the given expression."""
    # A shell variable that the step wants to escape is written
    # between braces: the pipeline leaves it alone.
    if expression.startswith("'") and expression.endswith("'"):
        return True
    # The text of a string is not a name: the pipeline reads it as the
    # text that it is.
    bare = re.sub(r"'[^']*'|\"[^\"]*\"", " ", expression)
    # The parts of the expression that are not names: the text of a
    # string, the numbers, and the signs of the operators.
    names = NAME.findall(bare)
    if not names:
        # An expression without a name is a literal, or something that
        # the pipeline cannot read.
        return bool(re.fullmatch(r"[\s'\"0-9.,:]*", expression))
    for name in names:
        root = name.split(".")[0].split("[")[0]
        if root not in CONTEXTS:
            return False
    return True


def main():
    failures = []
    if len(sys.argv) > 1:
        # The file that is read is named on the command line: the check
        # can therefore be made against a file that is not the one of
        # the repository.
        files = [Path(argument) for argument in sys.argv[1:]]
    else:
        files = sorted(ROOT.glob(".github/workflows/*.yml"))
        files += sorted(ROOT.glob(".github/workflows/*.yaml"))
    if not files:
        failures.append("the repository has no workflow file")
    for path in files:
        text = path.read_text(encoding="utf-8")
        for line, expression in expressions(text):
            if not known(expression):
                failures.append(f"{name(path)}:{line}: the pipeline cannot read {{{expression}}}")
    for failure in failures:
        print(f"the pipeline cannot start: {failure}")
    if failures:
        raise SystemExit(1)

    missing = scripts_of_the_workflows(files)
    for failure in missing:
        print(f"the step cannot find its reader: {failure}")
    if missing:
        raise SystemExit(1)
    print(
        "the pipeline can start: every expression of the workflows can be read, "
        "and every step finds the reader of the log"
    )


def name(path):
    """The name of a file, as the reader of the repository knows it."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return path.name


def scripts_of_the_workflows(files):
    """The failures of the scripts that the steps of the workflows call.

    A step runs in the directory that it names, and in the root of the
    repository when it names none.  A step that calls a script of the
    repository therefore has to name it in a way that leads to it from
    the directory of the step: a step that runs in the root of the
    repository and calls "../scripts/reader.py" looks for the script
    outside of the repository, where it is not, and the step fails with
    a message that names nothing.

    The file of the workflow is read as a text, and not as a document
    of yaml: the check has to run on every machine that runs the
    pipeline, and the reader of the yaml is not on every one of them.
    """
    failures = []
    for path in files:
        directory = None
        step_indent = None
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if stripped.startswith("- ") and (step_indent is None or indent <= step_indent):
                # A new step of a job: its keys are written two spaces
                # further to the right.
                step_indent = indent
                directory = None
                continue
            if step_indent is None:
                continue
            if indent == step_indent + 2 and stripped.startswith("working-directory:"):
                directory = stripped.split(":", 1)[1].strip().strip('"').strip("'")
                continue
            if "emit-annotations.py" not in stripped:
                continue
            found = SCRIPT.search(stripped)
            if not found:
                continue
            script = found.group(1).strip('"').strip("'")
            if script.startswith("${{"):
                # The step names the workspace of the pipeline: the
                # reader of the log is looked for there, and the
                # directory of the step does not matter.
                script = script.split("/", 1)[1] if "/" in script else script
                resolved = os.path.normpath(script)
            else:
                resolved = os.path.normpath(os.path.join(directory or ".", script))
            if not (ROOT / resolved).is_file():
                failures.append(
                    f"{name(path)}:{number}: the step looks for {script} "
                    f"in {directory or 'the root of the repository'}, where the reader "
                    "of the log is not"
                )
    return failures


if __name__ == "__main__":
    main()
