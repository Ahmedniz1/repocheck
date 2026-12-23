"""Moved to repocheck/featurize.py (the scanner uses it for its second-opinion model)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from repocheck.featurize import *  # noqa: E402,F401,F403
from repocheck.featurize import features, line_profile  # noqa: E402,F401
