# volx — Volatility 2/3 Extended

[Roadmap](../README.md) · [Volatility manual](../volatility/README.md) · [Practice](../practice/README.md)

[volx](https://github.com/ABMKAROUI/volx) is a separate single-file Python CLI that launches external Volatility engines, translates selected plugin aliases, runs reports concurrently and organizes output. It does not parse Windows structures itself, generate missing symbols or determine whether a process is malicious. This page is based on the repository's README and implementation (`volx.py` blob `832dd19e0a37900a0f567cc3dcdaabad2e7e5fc8`).

## Install and verify

The upstream README declares Python 3.8+ and testing on Python 3.14. A modern Python 3.11+ environment is a conservative recommendation; check the upstream tests for the exact lower-version behavior. No third-party Python packages are needed by volx itself. The separate Volatility installation must already work. `volx` searches PATH for `vol2`, then Vol3 candidates `vol`, `vol3`, `vol.py` in its documented selection order; it does not activate a virtual environment for you.

```bash
git clone https://github.com/ABMKAROUI/volx.git
cd volx
python3 volx.py --help
python3 volx.py --list-plugins
vol -h
```

On Windows use `py -3 volx.py` or an activated environment with `python volx.py`. Check `Get-Command vol` and `Get-Command vol2` (if installed) before relying on the wrapper. Python packages inside a different inactive virtual environment may not be discoverable.

## Architecture and engine selection

```mermaid
flowchart TD
    A[CLI arguments] --> B{Explicit selection?}
    B -->|profile| C[Volatility 2 with profile]
    B -->|OS namespace| D[Volatility 3 with fixed OS]
    B -->|vol3 flag| E[Vol3 OS probe or cache]
    B -->|default| F[Vol2 imageinfo or compatible cache]
    F -->|profile found| C
    F -->|missing or unsuccessful| E
    E --> D
    C --> G[Resolve plugin plan]
    D --> G
    G --> H[Concurrent report subprocesses]
    G --> I[Selected dump operations]
    H --> J[Organized output and status]
    I --> J
```

`--profile` forces Vol2; `--os windows` forces Vol3 and skips detection, with no fallback for a wrong OS; `--vol3` forces Vol3 with OS probing. Without explicit selection, the code attempts Vol2 `imageinfo` before falling back to Vol3 probing. Probing uses `pslist`-style commands; success depends on available layers and symbols. A suggested profile is not definitive verification. `--dry-run` describes a plan without executing Volatility or writing outputs; it cannot establish that future detection or plugin execution will succeed.

## Core options

| Option | Meaning |
| --- | --- |
| `-f IMAGE` | Input image |
| `-p NAME ...` | One or more plugin names/aliases; defaults apply if no plugins or dump operations requested |
| `--profile PROFILE` / `--vol3` / `--os windows` | Engine and detection behavior |
| `-o DIR` | Base output directory; actual results under `DIR/volx` |
| `-s` | Categorize recognized reports |
| `--format text/json/csv` | Native renderer; use one of the three values |
| `--dry-run` / `--list-plugins` | Inspect plan or aliases |
| `--overwrite` | Regenerate requested existing reports |
| `--cache-detection` / `--refresh-detection` | Opt-in detection cache / refresh |
| `-dF OFFSETS` | Comma-separated file-object addresses |
| `-dP PIDS` / `-dM PIDS` | Comma-separated process executable / mapped memory requests |
| `-dR` | Dump registry hives (sensitive; restricted access) |

## Example: initial triage

```bash
python3 volx.py -f /cases/001/memory.raw --os windows -o /cases/001/run01 -s -p pslist psscan pstree cmdline netscan hivelist --dry-run
python3 volx.py -f /cases/001/memory.raw --os windows -o /cases/001/run01 -s -p pslist psscan pstree cmdline netscan hivelist
python3 volx.py -f /cases/001/memory.raw --os windows -o /cases/001/run01 -s --format csv -p pslist netscan
```

The default selection includes process, console, network, file, registry, DLL, malware and user-activity aliases; some do not have Vol3 equivalents. A known Windows image can bypass probing. Use a separate output base for each image and case; existing report filenames are not keyed to image identity, so reusing an output directory can silently retain reports from another image. Keep console output/diagnostics as part of the case record.

## Aliases and version compatibility

`VOL2_TO_VOL3` maps familiar names such as `pslist` to `windows.pslist.PsList`, `hivelist` to `windows.registry.hivelist.HiveList`, and `mftparser` to `windows.mftscan.MFTScan`. Explicit dotted names are passed through (or prefixed with selected OS when appropriate). The reviewed mapping still points `malfind`, `psxview` and `ldrmodules` at older namespaces; newer engines may expose deprecated aliases or move them under `windows.malware`. Use native dotted names as a workaround where local help confirms them:

```bash
python3 volx.py -f memory.raw --os windows -p windows.malware.malfind windows.malware.psxview
```

`iehistory`, `clipboard`, `connscan`, `sockscan` (Windows), and `hivedump` have no direct mapped Vol3 equivalent and are skipped; `apihooks` maps to IAT, not a complete API-hook detector. `dumpregistry` maps to a hive-listing plugin for reports, not dumping unless the dedicated operation is requested. Linux/macOS coverage is partial; do not infer equivalent support from names alone. Dotted names may be filed under `misc` when categorized because categories are keyed by short aliases.

## Artifact operations and implementation

For an authorized lab image, after observing the correct object/PID:

```bash
python3 volx.py -f memory.raw --os windows -o case-out -dF 0xffff800012345000
python3 volx.py -f memory.raw --os windows -o case-out -dP 4242 -dM 4242
```

The addresses and PID are illustrative. The Vol2 file operation uses `dumpfiles` with a physical address, while Vol3 tries both physical and virtual addressing and selects available candidates. Check the source address type yourself; a result from a fallback attempt is not proof of the intended object. Vol3 process-image recovery calls `windows.pslist.PsList --pid ... --dump`; mapped memory uses `windows.memmap.Memmap --pid ... --dump`. Registry recovery uses `windows.registry.hivelist.HiveList --dump`. Vol2 uses its respective `procdump`, `memdump`, `dumpregistry` commands. Temporary staging and collision-safe unique destination filenames protect prior recovered artifacts from straightforward replacement; names/selection can differ from native outputs. Windows-focused Vol3 dumping is not general Linux/macOS extraction. Do not attempt to dump a normal user executable from PID 4, which lacks an ordinary user-mode image/PEB.

## When to use direct Volatility instead

| Need | Use |
| --- | --- |
| Fast unfiltered first-pass reports across several plugins | volx |
| One PID with custom plugin arguments, a registry key, a YARA rule | Direct Volatility (no general arbitrary plugin argument passthrough) |
| Diagnose symbol/layer errors or select explicit symbol paths | Direct Volatility |
| Preserve native output without wrapper filtering | Direct Volatility |
| Collect selected files/process images/mapped memory | volx for convenience; verify provenance with direct plugins |

```bash
vol -f memory.raw windows.handles --pid 4242
vol -f memory.raw windows.registry.printkey --key 'Microsoft\Windows\CurrentVersion\Run'
```

## Limitations worth knowing

- Reports use native renderers only, not automatic conversion. Vol2 2.6 does not support CSV for every plugin; upstream README mentions Vol3 2.28.1 tests. Verify your installation.
- Outputs under `EMPTY_THRESHOLD = 200` bytes may be discarded even if valid JSON/CSV or meaningful text. A missing file is not a negative forensic result. Check warnings and rerun directly.
- `ThreadPoolExecutor` dispatches report work concurrently; on a large image several full scans can compete for CPU, RAM and storage I/O. No universal speedup is guaranteed.
- The detection cache records resolved image path, size, mtime and binary identity, not cryptographic evidence integrity. It is opt-in and scoped to the output directory; explicit profile/OS runs do not use it. Preserve evidence hashes independently.
- Existing report files are skipped by default. `--overwrite` requests targeted replacement. No wrapper substitutes for case logging, raw output preservation or independent corroboration.

See [upstream README](https://github.com/ABMKAROUI/volx/blob/main/README.md) and [implementation](https://github.com/ABMKAROUI/volx/blob/main/volx.py). Run upstream tests (`python3 -m unittest test_volx -v`) in your own environment; live tests require a suitable memory image. No live wrapper tests were performed for this documentation edition.
