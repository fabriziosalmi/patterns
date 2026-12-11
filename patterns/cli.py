"""
The command line: `python3 -m patterns <command>`.

    list                         the targets there are
    validate [--input FILE]      check an IR file against its schema
    build --target T | --all     compile the IR into a target's files
          [--input FILE] [--out DIR] [--check]
    coverage [--json]            what each target does with each rule
             [--write | --check]
    diff OLD NEW                 what changed between two versions of the rules
         [--json FILE] [--no-targets]
    package --out DIR            the files of a release, and what to call it

`build` writes each target under `--out` (default `waf_patterns`) in a directory
named after it, and with `--all` the coverage matrix as `coverage.json` beside
them. A generated file an earlier build left there and this one does not write is removed. It refuses to write anything if a target would write a regular expression
its engine does not compile. With `--check` it writes nothing and exits 1 if the
files on disk are not what the IR produces, which is how CI tells a stale commit.

`diff` compares two IR files by rule and, unless `--no-targets`, says what the
change does to each target. It prints the summary as Markdown and `--json` writes
the whole of it. It reports and does not judge: it exits 0 whatever it finds.

`package` writes what a release holds (one archive per target that is the same bytes
for the same files, coverage.json, changes.json, SHA256SUMS and release.json) and
chooses its tag. See patterns/release.py. With GITHUB_OUTPUT set it also writes
`tag`, `publish` and `crs_ref` for the workflow. `--cite CITATION.cff` makes that file
name the release, if there is one to publish.

`coverage` prints the matrix as a table. `--write` puts that table in the files
that show it (README.md and docs/coverage.md, between `coverage:start` and
`coverage:end`), and `--check` exits 1 if they are out of date.
"""

import argparse
import logging
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

import datetime
import json

from patterns import backends, coverage, diff, ir, release
from patterns.backends import Compiled
from patterns.backends._common import GENERATED

logger = logging.getLogger("patterns")

DEFAULT_OUT = Path("waf_patterns")
COVERAGE_FILE = "coverage.json"

# Where the coverage table is shown. Each file holds one block of it, between
# these two lines, and `coverage --write` replaces what is between them.
COVERAGE_DOCS = ("README.md", "docs/coverage.md")
_BLOCK = re.compile(r"(<!-- coverage:start -->\n)(.*?)(<!-- coverage:end -->)", re.DOTALL)

# The committed files are built with 3.11 or later. The dialect check parses a
# pattern with Python's own parser to find the constructs a target's engine lacks, and
# only from 3.11 does that parser know atomic groups and possessive quantifiers, which
# Go's RE2 (Traefik) does not have. Before 3.11 the same IR gives the same files today,
# but a pattern with one would be written for an engine that rejects it. (It used to
# differ for Apache, whose gate was `re.compile`, which from 3.11 rejects a global flag
# such as `(?i)` that is not at the start; the gate is the dialect check now.)
OUTPUT_PYTHON = (3, 11)


def _configure_logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")


def _warn_if_python_is_old() -> None:
    if sys.version_info < OUTPUT_PYTHON:
        logger.warning(
            "Python %d.%d: the output is built with %d.%d or later. Older versions accept "
            "some patterns newer ones reject, so this may write rules the committed files "
            "do not have.", *sys.version_info[:2], *OUTPUT_PYTHON)


def write_files(files: Dict[str, str], directory: Path, check: bool = False) -> List[str]:
    """
    Writes files into `directory`, or compares what is there.

    Returns:
        With `check`, what is wrong: one line per file that is missing or
        differs. Empty otherwise, and empty when everything matches.
    """
    problems: List[str] = []
    for relative in sorted(files):
        path = directory / relative
        content = files[relative].encode("utf-8")
        if check:
            if not path.is_file():
                problems.append(f"missing: {path}")
            elif path.read_bytes() != content:
                problems.append(f"differs: {path}")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        logger.info(f"Wrote {path}")
    return problems


def remove_stale(files: Dict[str, str], directory: Path, check: bool = False) -> List[str]:
    """
    Removes the files an earlier build wrote into `directory` and this one does not.

    What ships in an archive is the whole directory, so a file that is no longer written
    stays in it, and goes on being read. A rule set that renames or drops a list leaves
    one behind: CRS 4.31 turned two phrase lists into regular expressions. Only a file
    that says it was generated here is touched: `--out` can be a directory with other
    things in it, and the README and the bad-bot list are written by something else.

    Returns:
        With `check`, what is wrong: one line per file that is left over. Empty otherwise.
    """
    problems: List[str] = []
    for path in sorted(directory.glob("*")):
        if path.name in files or not path.is_file():
            continue
        with open(path, "rb") as f:
            if not f.readline().startswith(GENERATED.encode("utf-8")):
                continue
        if check:
            problems.append(f"left over: {path}")
            continue
        path.unlink()
        logger.info(f"Removed {path}, which is no longer written")
    return problems


def build_target(target: str, rules: ir.IR, directory: Path, check: bool = False) -> List[str]:
    """
    Builds one target into `directory`, or compares what is there.

    Args:
        target: A registered backend name.
        rules: The IR.
        directory: Where the target's files go.
        check: Compare instead of write.

    Returns:
        With `check`, what is wrong. See `write_files`.
    """
    files = backends.get(target).render(rules)
    return write_files(files, directory, check) + remove_stale(files, directory, check)


def _list(args: argparse.Namespace) -> int:
    for name in backends.names():
        print(f"{name:10} {backends.get(name).title}")
    return 0


def _validate(args: argparse.Namespace) -> int:
    try:
        problems = ir.validate(args.input)
    except ImportError:
        print("validate needs the `jsonschema` package: pip install -r requirements.txt", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"cannot read {args.input}: {e}", file=sys.stderr)
        return 1
    for problem in problems:
        print(problem)
    if problems:
        print(f"{args.input}: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print(f"{args.input}: valid")
    return 0


def _build(args: argparse.Namespace) -> int:
    targets = backends.names() if args.all else args.target
    _warn_if_python_is_old()
    try:
        rules = ir.load(args.input)
    except (OSError, ValueError) as e:
        print(f"cannot read {args.input}: {e}", file=sys.stderr)
        return 1
    logger.info(f"Loaded {len(rules.rules)} rules ({rules.crs_ref}).")

    compiled: Dict[str, Compiled] = {t: backends.get(t).compile(rules) for t in targets}

    # A regular expression the target's engine refuses is a configuration that
    # does not load. Nothing is written if a backend would write one.
    if sys.version_info >= OUTPUT_PYTHON:
        refused = [line for t in targets
                   for line in coverage.dialect_problems(backends.get(t), rules, compiled[t])]
        if refused:
            for line in refused:
                print(line, file=sys.stderr)
            print(f"{len(refused)} expression(s) would not compile on their target; nothing written",
                  file=sys.stderr)
            return 1
    else:
        logger.warning("Python %d.%d: the regular expressions are not checked against the "
                       "targets' engines; that needs %d.%d or later.",
                       *sys.version_info[:2], *OUTPUT_PYTHON)

    problems: List[str] = []
    for target in targets:
        problems += write_files(compiled[target].files, args.out / target, check=args.check)
        problems += remove_stale(compiled[target].files, args.out / target, check=args.check)
    if args.all:
        matrix = coverage.to_json(coverage.report(
            rules, {t: (backends.get(t), compiled[t]) for t in targets}))
        problems += write_files({COVERAGE_FILE: matrix}, args.out, check=args.check)

    if args.check:
        for problem in problems:
            print(problem)
        if problems:
            print(f"{len(problems)} file(s) are not what {args.input} produces; "
                  "run `python3 -m patterns build --all` and commit the result", file=sys.stderr)
            return 1
        print(f"{', '.join(targets)}: output matches {args.input}")
    return 0


def _matrix(path: Path) -> Dict:
    """The coverage matrix of every target, from the IR at `path`."""
    rules = ir.load(path)
    return coverage.report(rules, {n: (backends.get(n), backends.get(n).compile(rules))
                                   for n in backends.names()})


def _coverage(args: argparse.Namespace) -> int:
    # The backends log every rule they drop, which is what this command is here
    # to summarise.
    logging.getLogger().setLevel(logging.ERROR)
    try:
        data = _matrix(args.input)
    except (OSError, ValueError) as e:
        print(f"cannot read {args.input}: {e}", file=sys.stderr)
        return 1
    table = coverage.to_markdown(data)

    if not (args.write or args.check):
        print(coverage.to_json(data) if args.json else table, end="")
        return 0

    stale: List[str] = []
    for name in COVERAGE_DOCS:
        path = ir.REPO_ROOT / name
        text = path.read_text(encoding="utf-8")
        if not _BLOCK.search(text):
            print(f"{name}: no coverage:start / coverage:end block", file=sys.stderr)
            return 1
        updated = _BLOCK.sub(lambda m: m.group(1) + table + m.group(3), text)
        if updated != text:
            stale.append(name)
            if args.write:
                path.write_text(updated, encoding="utf-8")
                logger.info(f"Updated {name}")
    if args.check and stale:
        print(f"{', '.join(stale)}: the coverage table is out of date; "
              "run `python3 -m patterns coverage --write`", file=sys.stderr)
        return 1
    return 0


def _diff(args: argparse.Namespace) -> int:
    logging.getLogger().setLevel(logging.ERROR)
    try:
        old, new = ir.load(args.old), ir.load(args.new)
    except (OSError, ValueError) as e:
        print(f"cannot read the rules: {e}", file=sys.stderr)
        return 1
    change = diff.compare(old, new, targets=not args.no_targets)
    if args.json:
        args.json.write_text(diff.to_json(change), encoding="utf-8")
    print(diff.to_markdown(change, args.limit), end="")
    return 0


def _package(args: argparse.Namespace) -> int:
    logging.getLogger().setLevel(logging.ERROR)
    try:
        rules = ir.load(args.rules)
    except (OSError, ValueError) as e:
        print(f"cannot read {args.rules}: {e}", file=sys.stderr)
        return 1
    if rules.crs_ref in ("", "latest"):
        # `latest` is what the extractor writes when it could not resolve a tag. A
        # release named for it would say nothing about what it is.
        print(f"{args.rules} does not say which CRS tag it was read from", file=sys.stderr)
        return 1
    existing = args.existing_tags.read_text().split() if args.existing_tags else []
    previous = (args.previous_sums.read_text() if args.previous_sums and args.previous_sums.is_file()
                else None)
    date = args.date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    try:
        made = release.package(
            args.out, args.source, args.rules, date, rules.crs_ref, args.commit, args.run_url,
            existing, previous,
            extra={"coverage.json": args.coverage, "changes.json": args.changes})
        if args.cite and made["publish"]:
            release.cite(args.cite, made["tag"], date)
    except ValueError as e:
        print(f"cannot name the release: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"tag": made["tag"], "publish": made["publish"]}))
    target = os.getenv("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as f:
            f.write(f"tag={made['tag']}\npublish={str(made['publish']).lower()}\n"
                    f"crs_ref={rules.crs_ref}\n")
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m patterns",
        description="Compile the OWASP CRS intermediate representation into web server configuration.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("list", help="list the targets").set_defaults(run=_list)

    validate = commands.add_parser("validate", help="check an IR file against its schema")
    validate.add_argument("--input", type=Path, default=ir.DEFAULT_INPUT, help="the IR file (default: owasp_rules.json)")
    validate.set_defaults(run=_validate)

    build = commands.add_parser("build", help="compile the IR into a target's files")
    which = build.add_mutually_exclusive_group(required=True)
    which.add_argument("--target", action="append", choices=backends.names(),
                       help="a target to build; repeat for several")
    which.add_argument("--all", action="store_true", help="build every target")
    build.add_argument("--input", type=Path, default=ir.DEFAULT_INPUT, help="the IR file (default: owasp_rules.json)")
    build.add_argument("--out", type=Path, default=DEFAULT_OUT,
                       help="where targets go, one directory each (default: waf_patterns)")
    build.add_argument("--check", action="store_true",
                       help="write nothing; exit 1 if the files on disk differ from what the IR produces")
    build.set_defaults(run=_build)

    show = commands.add_parser("coverage", help="what each target does with each rule")
    show.add_argument("--input", type=Path, default=ir.DEFAULT_INPUT, help="the IR file (default: owasp_rules.json)")
    show.add_argument("--json", action="store_true", help="print coverage.json instead of the table")
    mode = show.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="put the table in README.md and docs/coverage.md")
    mode.add_argument("--check", action="store_true",
                      help="exit 1 if the table in README.md and docs/coverage.md is out of date")
    show.set_defaults(run=_coverage)

    compare = commands.add_parser("diff", help="what changed between two versions of the rules")
    compare.add_argument("old", type=Path, help="the earlier IR file")
    compare.add_argument("new", type=Path, help="the later IR file")
    compare.add_argument("--json", type=Path, help="write the whole change here (changes.json)")
    compare.add_argument("--no-targets", action="store_true",
                         help="do not compile both versions to say what the change does to each target")
    compare.add_argument("--limit", type=int, default=25,
                         help="how many rules to list under each heading (default: 25)")
    compare.set_defaults(run=_diff)

    pack = commands.add_parser("package", help="the files of a release, and what to call it")
    pack.add_argument("--out", type=Path, required=True, help="where the release files go")
    pack.add_argument("--source", type=Path, default=DEFAULT_OUT, help="the directory with a directory per target")
    pack.add_argument("--rules", type=Path, default=ir.DEFAULT_INPUT, help="the IR the output was built from")
    pack.add_argument("--coverage", type=Path, default=DEFAULT_OUT / COVERAGE_FILE)
    pack.add_argument("--changes", type=Path, default=Path("changes.json"))
    pack.add_argument("--date", help="YYYY-MM-DD, UTC (default: today)")
    pack.add_argument("--commit", default="", help="the commit the release is of")
    pack.add_argument("--run-url", default="", help="the url of the workflow run")
    pack.add_argument("--existing-tags", type=Path, help="a file with the tags that are releases, one a line")
    pack.add_argument("--previous-sums", type=Path, help="the previous release's SHA256SUMS")
    pack.add_argument("--cite", type=Path, metavar="CITATION.cff",
                      help="if the release is to be published, make this file name it")
    pack.set_defaults(run=_package)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    _configure_logging()
    args = _parser().parse_args(argv)
    return args.run(args)


def run_legacy(target: str) -> int:
    """
    What `json2<target>.py` does: one target, configured by environment.

    `INPUT_FILE` and `OUTPUT_DIR` are the variables those scripts read, and
    `OUTPUT_DIR` is the directory of the target itself, not a root.
    """
    _configure_logging()
    _warn_if_python_is_old()
    print(f"json2{target}.py is deprecated: use `python3 -m patterns build --target {target}`",
          file=sys.stderr)
    default_dir = DEFAULT_OUT / target
    try:
        rules = ir.load(os.getenv("INPUT_FILE", str(ir.DEFAULT_INPUT)))
        build_target(target, rules, Path(os.getenv("OUTPUT_DIR", str(default_dir))))
    except Exception as e:
        logger.critical(f"Script failed: {e}")
        return 1
    return 0
