"""Allow `python -m cti_aggregator <command>`."""
import sys

from .cli import main

sys.exit(main())
