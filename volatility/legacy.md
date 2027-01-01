# Volatility 2 — legacy images and migration

[Manual](README.md) · [Roadmap](../README.md)

Volatility 2 is archived and uses Python 2.7 and OS profiles. Some old CTF images are easier to analyze with it, but use an isolated legacy environment with no sensitive data or unnecessary network access. The examples assume an installed wrapper named `vol2` (alternatively use `python2 vol.py`). Do not install arbitrary profiles or plugins from untrusted write-ups.

## Identify a profile

```bash
vol2 -f memory.raw imageinfo
vol2 --info
vol2 -f memory.raw --profile=Win7SP1x64 kdbgscan
vol2 -f memory.raw --profile=Win7SP1x64 pslist
```

The profile shown is illustrative. `imageinfo` suggests candidate profiles; validate with KDBG, architecture, time, plausible process results and multiple plugins. The first suggestion is not always correct. A wrong profile may yield plausible but invalid rows. Volatility 3 instead uses layers and matching symbol tables; it does not take `--profile`.

## Command migration table

Commands below omit the common prefix: Vol2 `vol2 -f memory.raw --profile=Win7SP1x64`, Vol3 `vol -f memory.raw`. For Vol3 dumps place `-o recovered` **before** the plugin; for Vol2 `-D recovered` is a plugin option. Replace the profile, PID and offset as necessary.

| Task | Volatility 2 | Volatility 3 (2.28.0 baseline) |
| --- | --- | --- |
| Image identification | `imageinfo` | `windows.info` |
| Active processes | `pslist` | `windows.pslist` |
| Pool scan / tree | `psscan` / `pstree` | `windows.psscan` / `windows.pstree` |
| Cross-view | `psxview` | `windows.malware.psxview` (views differ) |
| Command line | `cmdline -p 4242` | `windows.cmdline --pid 4242` |
| DLLs | `dlllist -p 4242` | `windows.dlllist --pid 4242` |
| Handles | `handles -p 4242` | `windows.handles --pid 4242` |
| Network (Vista+) | `netscan` | `windows.netscan` |
| XP/2003 connections | `connections`, `connscan`, `sockets`, `sockscan` | Not direct equivalents; validate OS support |
| File objects | `filescan` | `windows.filescan` (offset semantics differ) |
| File dump | `dumpfiles -Q 0x12345000 -D recovered` (physical object address) | `windows.dumpfiles --physaddr 0x12345000` if physical; use `--virtaddr` for virtual |
| Process image | `procdump -p 4242 -D recovered` | `windows.pslist --pid 4242 --dump` |
| Process memory | `memdump -p 4242 -D recovered` | `windows.memmap --pid 4242 --dump` |
| Registry hives | `hivelist` | `windows.registry.hivelist` |
| Registry key | `printkey -K 'Microsoft\Windows\CurrentVersion\Run'` | `windows.registry.printkey --key 'Microsoft\Windows\CurrentVersion\Run'` |
| Dump hives | `dumpregistry -D recovered` | `windows.registry.hivelist --dump` |
| VAD metadata | `vadinfo -p 4242` | `windows.vadinfo --pid 4242` |
| Injection heuristics | `malfind -p 4242` | `windows.malware.malfind --pid 4242` |
| YARA process scan | `yarascan --yara-file lab-marker.yar -p 4242` | `windows.vadyarascan --yara-file lab-marker.yar --pid 4242` |
| MFT scan | `mftparser` | `windows.mftscan.MFTScan` (resident data/ADS separate) |
| IE history | `iehistory` | No direct core equivalent |
| Clipboard | `clipboard` | No direct core equivalent in baseline |
| API hooks / hollowing | `apihooks` / third-party `hollowfind` | Not exact equivalents; examine available malware/IAT plugins |

Vol2 `mftparser` can examine resident content in supported records; check `vol2 mftparser -h` for version-specific extraction options. Vol2 `--yara-file` (or `-y`) loads a rule file; `--yara-rules` (or `-Y`) accepts inline search criteria, not a path to a rule file. Vol2 YARA rule matching is not implicitly case-insensitive for arbitrary rules. `iehistory` parses legacy Index.dat artifacts, not modern browser histories. See the [Vol2 command reference](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference) and [malware reference](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference-Mal). Use the [volx guide](../tools/volx.md) for engine selection and alias limitations.
