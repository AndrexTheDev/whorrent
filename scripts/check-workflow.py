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
    files = sorted(ROOT.glob(".github/workflows/*.yml"))
    files += sorted(ROOT.glob(".github/workflows/*.yaml"))
    if not files:
        failures.append("the repository has no workflow file")
    for path in files:
        text = path.read_text(encoding="utf-8")
        for line, expression in expressions(text):
            if not known(expression):
                failures.append(
                    f"{path.relative_to(ROOT)}:{line}: the pipeline cannot read {{{expression}}}"
                )
    for failure in failures:
        print(f"the pipeline cannot start: {failure}")
    if failures:
        raise SystemExit(1)
    print("the pipeline can start: every expression of the workflows can be read")


if __name__ == "__main__":
    main()
