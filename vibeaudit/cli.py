"""Entry point: `python -m vibeaudit scan [--path PATH] [--commit COMMIT] [--base REF | --staged --message MSG] [--format text|json|sarif] [--fail-on high|medium|low]`."""

import argparse
import sys

from . import git_utils, report
from .checks import iac, intent, packages, secrets


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vibeaudit",
        description="Audit AI-agent-generated code for slopsquatting, hardcoded "
                     "secrets, insecure IaC defaults, and intent-violating logic.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan a directory / commit")
    scan.add_argument("--path", default=".", help="directory to scan (default: current directory)")
    scan.add_argument("--commit", default="HEAD", help="commit to use for the intent check (default: HEAD)")
    source = scan.add_mutually_exclusive_group()
    source.add_argument(
        "--base",
        metavar="REF",
        help="run the intent check on everything --commit adds since it branched from REF, "
             "e.g. main; the static checks still scan the whole --path directory",
    )
    source.add_argument(
        "--staged",
        action="store_true",
        help="use the staged diff (git diff --cached) for the intent check, e.g. in a "
             "pre-commit hook; the static checks still scan the whole --path directory",
    )
    scan.add_argument(
        "--message",
        help="intended commit message for the intent check with --staged "
             "(without it, the intent check is skipped)",
    )
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="output format")
    scan.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default="low",
        help="exit 1 only if a finding is at or above this severity (default: low, i.e. any "
             "finding); all findings are still reported",
    )

    return parser


def run_scan(args):
    base = getattr(args, "base", None)  # callers may pass a Namespace without it
    findings = []
    findings.extend(packages.check(args.path))
    findings.extend(secrets.check(args.path))
    findings.extend(iac.check(args.path))
    suppressed = secrets.suppressed_count + iac.suppressed_count
    if suppressed:
        print(f"note: {suppressed} finding(s) suppressed by vibeaudit:ignore", file=sys.stderr)

    if args.staged and not args.message:
        print("warning: skipping intent check, --staged requires --message", file=sys.stderr)
    elif git_utils.is_git_repo(args.path):
        try:
            if args.staged:
                message = args.message
                diff = git_utils.get_staged_diff(args.path)
            elif base is not None:
                message = git_utils.get_range_messages(base, args.commit, args.path)
                diff = git_utils.get_range_diff(base, args.commit, args.path)
            else:
                message = git_utils.get_commit_message(args.commit, args.path)
                diff = git_utils.get_commit_diff(args.commit, args.path)
            if not diff.strip():
                print("warning: the selected diff is empty, intent check had nothing to review", file=sys.stderr)
            findings.extend(intent.check(message, diff))
        except intent.IntentCheckSkipped as e:
            print(f"warning: skipping intent check ({e})", file=sys.stderr)
        except git_utils.GitError as e:
            print(f"warning: skipping intent check, could not read git history ({e})", file=sys.stderr)
    else:
        print("warning: skipping intent check, not a git repository", file=sys.stderr)

    if args.format == "json":
        print(report.render_json(findings))
    elif args.format == "sarif":
        print(report.render_sarif(findings))
    else:
        print(report.render_text(findings))

    return 1 if any(report.at_or_above(f, args.fail_on) for f in findings) else 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    parser.print_help()
    return 1
