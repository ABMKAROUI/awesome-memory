# Volatility 3 — practical manual

[Roadmap](../README.md) · [Methodology](../foundations/08-methodology.md)

Volatility is a framework for interpreting memory images, not a live acquisition tool or an automated malware verdict engine. This manual covers commonly useful Windows plugins rather than every class in the framework. Its versioned reference is [Volatility 3 2.28.0](https://volatility3.readthedocs.io/en/v2.28.0/). Local `vol -h` and `vol PLUGIN -h` are authoritative for your installation. All commands assume a verified working copy called `memory.raw`, a separate analysis directory, compatible symbols and an installed `vol` entry point. PIDs and offsets in commands are examples: replace them with your own results. No sample rows are presented as actual observed evidence.

## Manual index

| Page | Plugins / topics |
| --- | --- |
| [01 — Installation, architecture and image identification](01-setup.md) | info, symbols, CLI, renderers, troubleshooting |
| [02 — Processes, identity and modules](02-processes.md) | pslist, psscan, pstree, psxview, cmdline, envars, getsids, privileges, handles, dlllist, ldrmodules, threads, sessions, consoles, cmdscan |
| [03 — Network and registry](03-network-registry.md) | netscan, netstat, hivelist, hivescan, printkey, userassist, svcscan, scheduled_tasks, shimcachemem, amcache |
| [04 — Memory regions, injection and YARA](04-memory.md) | vadinfo, vadwalk, malfind, hollowprocesses, suspicious_threads, pebmasquerade, memmap, vadyarascan, yarascan |
| [05 — Files, MFT and strings](05-files.md) | filescan, dumpfiles, mftscan, resident data, alternate streams, strings |
| [06 — Kernel and timeline](06-kernel-timeline.md) | modules, modscan, driverscan, driverirp, callbacks, ssdt, unloadedmodules, timeliner |
| [Legacy Volatility 2](legacy.md) | Profiles, syntax and migration pitfalls |

## Quick triage commands

```bash
vol -f memory.raw windows.info
vol -f memory.raw windows.pslist
vol -f memory.raw windows.psscan
vol -f memory.raw windows.pstree
vol -f memory.raw windows.cmdline
vol -f memory.raw windows.netscan
vol -f memory.raw windows.registry.hivelist
vol -f memory.raw windows.malware.malfind
```

Read every report in relation to the question. Use the [triage checklist](../foundations/08-methodology.md) before expanding into targeted commands. `windows.malware.*` is the preferred modern namespace for relocated plugins in the versioned reference; old versions may expose `windows.malfind`, `windows.psxview`, and `windows.ldrmodules` instead. Do not assume old aliases are retained forever. A successful plugin invocation still requires valid data in the capture.

## Command status legend

- **Direct:** no plugin-specific argument required; common image/symbol requirements still apply.
- **Targeted:** pass an observed PID, key, offset or other filter; do not use example values blindly.
- **Conditional:** build, optional dependencies or framework release can affect availability.
- **External:** additional local tool or parsing is required; no implicit Volatility support.

Each plugin section explains mechanism, syntax, fields, investigative value, CTF pivot and complementary tools. For repeatable batches see [volx](../tools/volx.md), not a replacement for this manual.
