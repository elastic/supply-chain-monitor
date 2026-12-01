"""Offline unit tests. Run with: python -m unittest discover -s tests -t ."""

import logging

# monitor.py calls logging.basicConfig() at import time (stderr + logs/monitor_*.log).
# basicConfig is a no-op once the root logger has a handler, so this keeps test
# runs out of the real log file.
logging.getLogger().addHandler(logging.NullHandler())
