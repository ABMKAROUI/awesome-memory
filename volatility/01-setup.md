# 01 — Volatility 3 setup, layers and symbols

[Manual](README.md) · Next: [Processes](02-processes.md)

## Install a reproducible environment

Use a dedicated Python virtual environment. The reference here is 2.28.0 (Python 3.11+ is a reasonable lab choice; consult release metadata for exact requirements). Avoid mixing it with Volatility 2's legacy Python 2 dependencies.

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install 'volatility3==2.28.0'
vol -h
python -m pip show volatility3
```

Windows PowerShell (activation is optional):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install 'volatility3==2.28.0'
.\.venv\Scripts\vol.exe -h
```

If installing from [upstream source](https://github.com/volatilityfoundation/volatility3), pin a release tag/commit and use its documented entry point (`python vol.py` from a checkout). Verify hashes and record the release in your case log. Optional YARA support requires a compatible backend (for example `yara-python`); disassembly may require Capstone. Inspect the release's extras and plugin help for exact dependency requirements. Install optional tools in the analysis environment, not on the evidence host.

## Architecture

```mermaid
flowchart TD
    A[Evidence file] --> B[File or container layer]
    B --> C[Physical memory layer]
    C --> D[Kernel virtual translation]
    D --> E[Process virtual layers]
    S[Windows symbols and structure definitions] --> D
    S --> F[Typed objects]
    D --> F
    E --> F
    F --> G[Plugins]
    G --> H[TreeGrid renderer or artifact files]
```

The context stores configuration, layers, symbol tables and modules. Layer stacking recognizes supported container/translation arrangements; automagic attempts to satisfy plugin requirements. Symbols provide types and offsets rather than an entire OS copy. Windows kernel PDB identity (GUID and age) matters: the matching Intermediate Symbol Format (ISF) is derived from symbols and cached. Volatility can retrieve Windows symbols automatically when available; pre-populate them from a trusted source for offline analysis and preserve provenance. Network-specific structures and other symbol requirements may still cause individual plugins to fail.

## CLI structure

```text
vol [global options] PLUGIN [plugin options]
```

```bash
vol -h
vol windows.pslist -h
vol -f memory.raw windows.pslist --pid 4242
vol -f memory.raw -r csv windows.pslist > pslist.csv
vol -f memory.raw -r json windows.netscan > netscan.json
mkdir -p recovered
vol -f memory.raw -o recovered windows.pslist --pid 4242 --dump
```

`-f` selects the evidence; `-o` controls artifact files, not stdout redirection; `-r` selects a native renderer. `--pid` and `--dump` belong to a plugin only if its help lists them. Fully qualified plugin class names are unambiguous; a unique module substring may also resolve. If a short name matches multiple plugins, use the full class path. Save stderr separately, e.g. `2> pslist.stderr`, and record exit status. Renderer and console encodings can vary; confirm CSV/JSON parses correctly. PowerShell older versions can change redirected text encoding; use appropriate encoding or native output handling.

## windows.info.Info — system identification

**Status:** direct, matching Windows symbols required.

```bash
vol -f memory.raw windows.info.Info
```

**Mechanism and purpose:** obtains kernel information through the constructed translation layer and kernel structures. **Read the output:** kernel base, DTB, architecture flags, layer and symbol names, Windows version/build-related values, system time and system root if available. Do not equate system time with a guaranteed capture timestamp; compare acquisition records. This plugin is not a universal hostname extractor. For host identity use corroborated registry or environment evidence. **Forensic use:** confirm plausible translation before trusting other results. **CTF:** identify OS architecture and build as a starting question. **Related:** pslist, hivelist, envars.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Plugin not listed / invalid choice | Installed version, optional imports, renamed namespace; use `vol -h` |
| Unsatisfied kernel layer | Correct OS, image type and readable physical ranges; obtain companion VM metadata |
| Unsatisfied symbol table | PDB identity, network/cached ISF, permissions, symbol paths, image corruption |
| Only one plugin fails | Build-specific structures, dependencies, plugin support; preserve diagnostics |
| Empty report | Actual absence, missing pages, filter, unsupported layout or parser error; inspect stderr and cross-check |
| Very slow scan | Image size and I/O; narrow to PID where supported, avoid unnecessary concurrent scans |

```bash
vol -vv -f memory.raw windows.info
vol -s /path/to/trusted-symbols --offline -f memory.raw windows.info
```

The second command is conditional: use actual ISFs, ensure `-s`/`--offline` are present in local help, and confirm the symbol match. Offline mode does not generate missing symbols from nothing. Some releases also expose cache controls; consult local help rather than indiscriminately deleting a case's cached data. If you only have a crash or process minidump, a different parser may be necessary. Volatility 3 does not require a Volatility 2 `--profile` and does not automatically choose the OS namespace for every command.

Sources: [CLI](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.cli.html), [symbol tables](https://volatility3.readthedocs.io/en/v2.28.0/symbol-tables.html), [Windows tutorial](https://volatility3.readthedocs.io/en/v2.28.0/getting-started-windows-tutorial.html).
