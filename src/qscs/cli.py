"""Command-line interface.

    qscs [scan] [TARGET] [options]     scan a repository (default command)
    qscs cloud collect --cloud aws,gcp,azure [-o DIR]   read-only cloud snapshot
    qscs diff OLD.cbom.json NEW.cbom.json
    qscs bench CORPUS_DIR
    qscs rules
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .model import CONF_RANK, PROFILE_IDS, SEV_RANK, SEVERITIES

FORMATS = ["text", "json", "html", "sarif", "cbom"]
EXIT_OK, EXIT_THRESHOLD, EXIT_ERROR = 0, 1, 2


def _scan_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="qscs", description="Read-only cross-language cryptography and post-quantum "
                                "readiness scanner.", epilog="Subcommands: cloud collect, diff, bench, rules (run 'qscs cloud -h').")
    p.add_argument("target", nargs="?", default=".", help="Directory to scan (default: .)")
    p.add_argument("--format", "-f", action="append", default=None,
                   help="Output format(s): text, json, html, sarif, cbom, all. Repeat or comma-separate. Default: text")
    p.add_argument("--output-dir", "-o", default="qscs-report", help="Directory for report files (default: qscs-report)")
    p.add_argument("--profile", choices=PROFILE_IDS, default="nist", help="Severity profile (default: nist)")
    p.add_argument("--exclude", action="append", default=[], metavar="PATTERN",
                   help="Exclude a directory/file name or glob (repeatable). Also read from .qscsignore")
    p.add_argument("--max-file-size", type=int, default=2 * 1024 * 1024, metavar="BYTES",
                   help="Skip source files larger than this (lockfiles allow 32 MiB). Default: 2 MiB")
    p.add_argument("--jobs", "-j", type=int, default=0, help="Worker processes (default: auto)")
    p.add_argument("--fail-on", choices=["never"] + SEVERITIES, default="never",
                   help="Exit 1 if an unsuppressed finding at or above this severity exists")
    p.add_argument("--fail-min-confidence", choices=["low", "medium", "high"], default="medium",
                   help="Only findings at or above this confidence count for --fail-on (default: medium)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low", help="Lowest severity shown in text output")
    p.add_argument("--baseline", type=Path, help="Baseline file; findings in it are marked 'unchanged'")
    p.add_argument("--new-only", action="store_true", help="With --baseline: show and gate only new findings")
    p.add_argument("--write-baseline", type=Path, metavar="FILE", help="Write current findings to a baseline file")
    p.add_argument("--no-snippets", action="store_true", help="Omit source snippets from all reports")
    p.add_argument("--cbom-version", choices=["1.7", "1.6"], default="1.7", help="CycloneDX spec version")
    p.add_argument("--timestamp", action="store_true", help="Add a timestamp to CBOM metadata (non-deterministic)")
    p.add_argument("--quiet", "-q", action="store_true", help="Text output: summary only")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colours")
    p.add_argument("--version", action="version", version=f"qscs {__version__}")
    c = p.add_argument_group("cloud (read-only)")
    c.add_argument("--cloud", metavar="PROVIDERS",
                   help="Collect and analyse cloud resources: aws, gcp, azure, all (comma-separated). Snapshot is "
                        "written to OUTPUT_DIR/cloud-snapshot/")
    c.add_argument("--cloud-snapshot", type=Path, metavar="DIR",
                   help="Analyse an existing snapshot from 'qscs cloud collect' (no cloud access needed)")
    c.add_argument("--cloud-only", action="store_true", help="Skip the code scan; report cloud findings only")
    c.add_argument("--sarif-include-cloud", action="store_true",
                   help="Also put cloud findings in SARIF (resource URI as location). Off by default")
    _cloud_args(c)
    return p


def _cloud_args(g) -> None:
    g.add_argument("--aws-profile", help="AWS CLI profile(s), comma-separated (default: the CLI's default credentials)")
    g.add_argument("--aws-regions", default="all", help="Comma-separated regions, or 'all' enabled regions (default)")
    g.add_argument("--gcp-scope", help="projects/ID, folders/NUM or organizations/NUM, comma-separated "
                                       "(default: gcloud's project)")
    g.add_argument("--azure-subscription", help="Subscription ID(s), comma-separated (default: az's current one)")
    g.add_argument("--azure-tenant", help="Tenant root management group, to query every subscription")
    g.add_argument("--cloud-workers", type=int, default=8, help="Parallel read-only calls (default: 8)")


def _cloud_opts(args, providers):
    from .cloud import CloudOptions
    return CloudOptions(providers=providers, aws_profile=args.aws_profile, aws_regions=args.aws_regions,
                        gcp_scope=args.gcp_scope, azure_subscription=args.azure_subscription,
                        azure_tenant=args.azure_tenant, workers=max(1, args.cloud_workers))


def _log(msg: str) -> None:
    print(msg, file=sys.stderr)


def _formats(values) -> list[str]:
    fmts: list[str] = []
    for v in values or ["text"]:
        for part in v.split(","):
            part = part.strip().lower()
            if part == "all":
                fmts.extend(FORMATS)
            elif part in FORMATS:
                fmts.append(part)
            elif part:
                raise ValueError(f"Unknown format '{part}'. Choose from: {', '.join(FORMATS + ['all'])}")
    return list(dict.fromkeys(fmts))


def _write(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def cmd_scan(argv) -> int:
    from .engine import ScanOptions, scan
    from .output import dumps
    from .output import html as html_out
    from .output import text as text_out
    from .output.cbom import to_cbom
    from .output.sarif import to_sarif
    from .suppress import write_baseline

    args = _scan_parser().parse_args(argv)
    try:
        fmts = _formats(args.format)
        out_dir = Path(args.output_dir).expanduser().resolve()
        file_fmts = [f for f in fmts if f != "text"]
        snapshot = args.cloud_snapshot
        if args.cloud:
            from .cloud import collect, parse_providers
            if snapshot:
                raise ValueError("use either --cloud or --cloud-snapshot, not both")
            snapshot = out_dir / "cloud-snapshot"
            collect(_cloud_opts(args, parse_providers(args.cloud)), snapshot, log=_log)
        if args.cloud_only and not snapshot:
            raise ValueError("--cloud-only requires --cloud or --cloud-snapshot")
        opts = ScanOptions(excludes=args.exclude, exclude_paths=[out_dir], max_bytes=args.max_file_size,
                           jobs=args.jobs, profile=args.profile, baseline=args.baseline, cloud_snapshot=snapshot,
                           code=not args.cloud_only)
        if args.new_only and not args.baseline:
            raise ValueError("--new-only requires --baseline")
        result = scan(args.target, opts)
    except (ValueError, OSError, json.JSONDecodeError) as e:
        print(f"qscs: error: {e}", file=sys.stderr)
        return EXIT_ERROR
    snippets = not args.no_snippets
    if args.new_only:
        result.findings = [f for f in result.findings if f.baseline_state != "unchanged"]
    if "text" in fmts:
        color = not args.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        sys.stdout.write(text_out.render(result, args.min_severity, color, args.new_only, args.quiet))
    if file_fmts:
        out_dir.mkdir(parents=True, exist_ok=True)
        if "json" in file_fmts:
            _write(out_dir / "report.json", dumps(result.to_dict(snippets)))
        if "html" in file_fmts:
            _write(out_dir / "report.html", html_out.render(result, snippets))
        if "sarif" in file_fmts:
            _write(out_dir / "report.sarif", dumps(to_sarif(result, snippets,
                                                            include_cloud=args.sarif_include_cloud)))
        if "cbom" in file_fmts:
            ts = None
            if args.timestamp:
                from datetime import datetime, timezone
                ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            _write(out_dir / "cbom.json", dumps(to_cbom(result, args.cbom_version, ts)))
        print(f"Reports written to: {out_dir}", file=sys.stderr if "text" not in fmts else sys.stdout)
    if args.write_baseline:
        n = write_baseline(result.findings, args.write_baseline)
        print(f"Baseline with {n} fingerprints written to {args.write_baseline}")
    if args.fail_on != "never":
        limit = SEV_RANK[args.fail_on]
        conf = CONF_RANK[args.fail_min_confidence]
        for f in result.active():
            if f.baseline_state == "unchanged":
                continue
            if SEV_RANK[f.severity] <= limit and CONF_RANK[f.confidence] <= conf:
                return EXIT_THRESHOLD
    return EXIT_OK


def cmd_diff(argv) -> int:
    from .diff import diff, render_text
    from .output import dumps
    p = argparse.ArgumentParser(prog="qscs diff", description="Compare two QSCS CBOM files.")
    p.add_argument("old", type=Path)
    p.add_argument("new", type=Path)
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--fail-on-new-vulnerable", action="store_true",
                   help="Exit 1 if the new CBOM adds quantum-vulnerable or broken assets")
    a = p.parse_args(argv)
    try:
        d = diff(a.old, a.new)
    except (ValueError, OSError, json.JSONDecodeError) as e:
        print(f"qscs diff: error: {e}", file=sys.stderr)
        return EXIT_ERROR
    sys.stdout.write(dumps(d) if a.format == "json" else render_text(d))
    return EXIT_THRESHOLD if a.fail_on_new_vulnerable and d["added_vulnerable"] else EXIT_OK


def cmd_bench(argv) -> int:
    from . import bench
    from .output import dumps
    p = argparse.ArgumentParser(prog="qscs bench", description="Measure precision/recall on a labelled corpus.")
    p.add_argument("corpus", type=Path)
    p.add_argument("--min-precision", type=float, default=0.0)
    p.add_argument("--min-recall", type=float, default=0.0)
    p.add_argument("--format", choices=["text", "json"], default="text")
    a = p.parse_args(argv)
    out = bench.run(a.corpus)
    sys.stdout.write(dumps(out) if a.format == "json" else bench.render(out))
    t = out["by_group"]["TOTAL"]
    return EXIT_THRESHOLD if t["precision"] < a.min_precision or t["recall"] < a.min_recall else EXIT_OK


def cmd_cloud(argv) -> int:
    from .cloud import collect, parse_providers
    p = argparse.ArgumentParser(prog="qscs cloud", description="Read-only cloud inventory snapshot. Runs only "
                                "list/describe/get commands of the aws, gcloud and az CLIs with your current "
                                "credentials; use a read-only role (AWS SecurityAudit, GCP roles/cloudasset.viewer, "
                                "Azure Reader + Key Vault Reader).")
    sub = p.add_subparsers(dest="action", required=True)
    c = sub.add_parser("collect", help="Collect a snapshot")
    c.add_argument("--cloud", required=True, metavar="PROVIDERS", help="aws, gcp, azure or all (comma-separated)")
    c.add_argument("--output-dir", "-o", type=Path, default=Path("cloud-snapshot"),
                   help="Snapshot directory (default: cloud-snapshot)")
    _cloud_args(c)
    a = p.parse_args(argv)
    try:
        paths = collect(_cloud_opts(a, parse_providers(a.cloud)), a.output_dir.expanduser().resolve(), log=_log)
    except (ValueError, OSError) as e:
        print(f"qscs cloud: error: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Snapshot written: {', '.join(str(x) for x in paths)}")
    print("Analyse with: qscs scan . --cloud-snapshot " + str(a.output_dir))
    return EXIT_OK


def cmd_rules(argv) -> int:
    from .rules import RULES
    for r in RULES.values():
        print(f"{r.id}  {r.title}")
    return EXIT_OK


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmds = {"cloud": cmd_cloud, "diff": cmd_diff, "bench": cmd_bench, "rules": cmd_rules, "scan": cmd_scan}
    if argv and argv[0] in cmds:
        return cmds[argv[0]](argv[1:])
    return cmd_scan(argv)


if __name__ == "__main__":
    raise SystemExit(main())
