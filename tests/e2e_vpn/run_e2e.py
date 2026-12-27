"""Unified CLI runner for tpt-browser Built-in VPN E2E test suite.

Usage:
  python tests/e2e_vpn/run_e2e.py --tier=self-check -v
  python tests/e2e_vpn/run_e2e.py --tier=1|2|3|4|all [--binary PATH] [--offline] [-v]
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import unittest

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

TIER_MODULES: dict[str, str] = {
    "self-check": "test_harness_self_check",
    "1": "test_tier1_features",
    "2": "test_tier2_boundaries",
    "3": "test_tier3_combinations",
    "4": "test_tier4_scenarios",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run tpt-browser VPN E2E test suite")
    parser.add_argument(
        "--tier",
        choices=["1", "2", "3", "4", "all", "self-check"],
        default="all",
        help="Which tier to run (default: all)",
    )
    parser.add_argument("--self-check", action="store_true", help="Alias for --tier=self-check")
    parser.add_argument("--binary", default=None, help="Path to tpt-browser.exe")
    parser.add_argument("--offline", action="store_true", help="Skip live network checks (e.g. http://ipleak.net/)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output")
    args = parser.parse_args(argv)

    tier_choice = "self-check" if args.self_check else args.tier
    if args.binary:
        os.environ["TPT_BROWSER_BIN"] = str(Path(args.binary).resolve())
    if args.offline:
        os.environ["TPT_E2E_OFFLINE"] = "1"

    tiers = ["self-check", "1", "2", "3", "4"] if tier_choice == "all" else [tier_choice]

    loader = unittest.TestLoader()
    verbosity = 2 if args.verbose else 1
    summaries: list[tuple[str, int, int, int, int, int]] = []
    all_ok = True

    for t in tiers:
        mod_name = TIER_MODULES[t]
        print(f"\n=== Running Tier {t} ({mod_name}) ===", flush=True)
        suite = loader.loadTestsFromName(mod_name)
        runner = unittest.TextTestRunner(verbosity=verbosity, stream=sys.stdout)
        result = runner.run(suite)
        ran = result.testsRun
        failures = len(result.failures)
        errors = len(result.errors)
        skipped = len(result.skipped)
        expected_failures = len(result.expectedFailures)
        unexpected_successes = len(result.unexpectedSuccesses)
        passed = ran - failures - errors - skipped - expected_failures - unexpected_successes
        summaries.append((t, ran, passed, failures, errors, skipped))
        if not result.wasSuccessful() or ran == 0 or passed <= 0:
            all_ok = False

    print("\n=== E2E Summary ===", flush=True)
    total_ran = total_passed = total_fail = total_err = total_skip = 0
    for item in summaries:
        t, ran, passed, fail, err, skip = item
        total_ran += ran
        total_passed += passed
        total_fail += fail
        total_err += err
        total_skip += skip
        print(
            f"  Tier {t:10s}: total={ran:3d}  passed={passed:3d}  failed={fail:3d}  errors={err:3d}  skipped={skip:3d}",
            flush=True,
        )
    print(
        f"  TOTAL          : total={total_ran:3d}  passed={total_passed:3d}  failed={total_fail:3d}  errors={total_err:3d}  skipped={total_skip:3d}",
        flush=True,
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
