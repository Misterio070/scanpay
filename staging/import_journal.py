"""Operator-only D1 import from a frozen ScanPay SQLite database."""

import argparse

from src import journal

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="Fully initialized, offline SQLite database")
    parser.add_argument("--writers-paused", action="store_true", required=True)
    args = parser.parse_args()
    journal.provision(args.source)
    print(
        "Verified encrypted revision 1. Keep the source offline until cutover is verified."
    )
