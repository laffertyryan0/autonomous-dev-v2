#!/usr/bin/env bash
# Project-specific validation entry point. No secrets or paid calls here.
set -euo pipefail
python3 -m unittest discover -s tests -v
