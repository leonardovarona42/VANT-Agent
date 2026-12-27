# Building VANT-Agent (Windows & Linux parity)

One builder for both platforms, no PowerShell required:

```sh
python tools/build.py test       # test suite
python tools/build.py package    # portable package + sbom.json + SHA256SUMS in dist/
python tools/build.py build      # native binary via PyInstaller if installed, else package
python tools/build.py checksums  # regenerate dist/SHA256SUMS
python tools/build.py sbom       # regenerate dist/sbom.json
```

CI runs tests on ubuntu-latest and windows-latest x Python 3.10-3.12 and
builds a package per OS with checksums. Legacy `*.ps1` build scripts are
deprecated wrappers delegating to `tools/build.py`; Windows install/uninstall
scripts unrelated to building are unchanged. Native Windows binary signing
remains release infrastructure (#2/#8).
