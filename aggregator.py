#!/usr/bin/env python3
"""Compatibility entry point. Prefer:  python -m cti_aggregator run"""

import sys

from cti_aggregator.cli import main

if __name__ == "__main__":
    sys.exit(main(["run", *sys.argv[1:]]))
