#!/bin/sh
# Thin wrapper; main flow is tools/build.py (issue #15)
exec python3 "$(dirname "$0")/tools/build.py" package "$@"
