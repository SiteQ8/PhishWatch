#!/usr/bin/env python3
"""
PhishWatch CLI
Command-line interface for the PhishWatch platform.
"""

import argparse
import json
import sys

from phishwatch import __version__


def main():
    parser = argparse.ArgumentParser(
        prog="phishwatch",
        description="PhishWatch: finds look-alike names in the certificate logs and scores them",
    )
    parser.add_argument("-V", "--version", action="version", version=f"PhishWatch {__version__}")

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # ── serve ──
    serve_p = sub.add_parser("serve", help="Start the web dashboard")
    serve_p.add_argument("-H", "--host", default="0.0.0.0", help="Address to listen on")
    serve_p.add_argument("-p", "--port", type=int, default=5000, help="Port (default: 5000)")
    serve_p.add_argument("--debug", action="store_true", help="Debug mode")

    # ── analyze ──
    analyze_p = sub.add_parser("analyze", help="Score one name")
    analyze_p.add_argument("domain", help="The name to score")
    analyze_p.add_argument("-b", "--brand", action="append", default=[], metavar="BRAND",
                           help="A brand of your own, scored like the built-in ones")
    analyze_p.add_argument("--json", action="store_true", dest="as_json", help="JSON output")

    # ── scan ──
    scan_p = sub.add_parser("scan", help="Look for words in newly registered names, with openSquat")
    scan_p.add_argument("-k", "--keywords", nargs="+", required=True, help="The words to look for")

    args = parser.parse_args()

    if args.command == "serve":
        from phishwatch.app import PhishWatch
        PhishWatch().run(host=args.host, port=args.port, debug=args.debug)

    elif args.command == "analyze":
        from phishwatch.config import Config
        from phishwatch.core.domain_analyzer import DomainAnalyzer
        from phishwatch.core.ics_iot_detector import ICSIoTDetector
        from phishwatch.core.threat_classifier import ThreatClassifier

        analyzer = DomainAnalyzer(Config.BRANDS + args.brand)
        classifier = ThreatClassifier()
        ics = ICSIoTDetector()

        analysis = analyzer.analyze(args.domain)
        ics_det = ics.analyze(args.domain)
        score = classifier.calculate_risk(args.domain, analysis, ics_det)
        report = classifier.report(args.domain, analysis, score, ics_det)

        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"\n{'='*60}")
            print("  PhishWatch")
            print(f"{'='*60}")
            print(f"  Domain:       {args.domain}")
            if report["readable"] != args.domain:
                print(f"  Reads as:     {report['readable']}")
            for odd, plain in report["lookalikes"].items():
                print(f"  Look-alike:   {odd} (U+{ord(odd):04X}) stands for {plain}")
            print(f"  Score:        {score} of 100")
            print(f"  Level:        {report['threat_level'].capitalize()}")
            print(f"  Imitates:     {analysis.get('similarity', {}).get('target') or 'no brand'}")
            if report.get("ics_context"):
                ctx = report["ics_context"]
                print("\n  Industrial words")
                print(f"  Category:     {ctx.get('category') or 'None'}")
                print(f"  Sector:       {ctx.get('sector') or 'None'}")
                print(f"  Vendors:      {', '.join(ctx.get('vendors', [])) or 'None'}")
                print(f"  Protocols:    {', '.join(ctx.get('protocols', [])) or 'None'}")
                print(f"  ATT&CK ICS:   {', '.join(ctx.get('mitre_techniques', [])) or 'None'}")
                print(f"  Confidence:   {ctx.get('confidence', 0):.0%}")
            print("\n  What to do:")
            for r in report.get("recommendations", []):
                print(f"    - {r}")
            print(f"{'='*60}\n")

    elif args.command == "scan":
        from phishwatch.core.opensquat_integration import OpenSquatIntegration
        osq = OpenSquatIntegration(keywords=args.keywords)
        results = osq.scan(args.keywords)
        if results:
            print(json.dumps(results, indent=2))
        else:
            print("Nothing found. This needs openSquat on the machine, see OPENSQUAT_PATH.")

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
