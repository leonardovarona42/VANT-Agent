# DEPRECATED: use `python tools/build.py package` from repo root (issue #15).
$ErrorActionPreference='Stop'
python "$(Split-Path $PSScriptRoot -Parent)/tools/build.py" package @args
