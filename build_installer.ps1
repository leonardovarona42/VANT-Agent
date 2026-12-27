# DEPRECATED: use the multiplatform builder (issue #15).
# This wrapper only delegates; PowerShell is no longer required to build.
$ErrorActionPreference='Stop'
python "$PSScriptRoot/tools/build.py" package @args
