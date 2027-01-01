# Practice — from questions to evidence

[Roadmap](../README.md) · [Methodology](../foundations/08-methodology.md) · [Volatility](../volatility/README.md) · [volx](../tools/volx.md)

## MemLabs

[MemLabs](https://github.com/stuxnet999/MemLabs) is a free, hands-on series of memory forensics CTF challenges. Start with Lab 0 and continue sequentially. The images are not redistributed here. Download them from the original links, verify hashes where supplied and keep them in an isolated lab. Older challenges may have been designed around Volatility 2; use the [legacy guide](../volatility/legacy.md) when necessary. A modern Vol3 plugin may recover the same artifact by a different mechanism, but not every legacy plugin has an equivalent.

## Spoiler-free lab workflow

1. Record challenge question, image hash and expected answer format. Identify the image/kernel before running broad plugins.
2. Use `pslist`, `psscan`, `pstree`, command lines and network inventory to establish context.
3. Choose a specific pivot from the table below. Run direct commands first, then use volx for repeatable batches.
4. Preserve exact result rows and any extraction provenance. Check for alternative candidates and validate content.
5. Write a short explanation of what the artifact establishes and what it does not. Consult hints/write-ups only after making a reasonable attempt.

| Question pattern | First pivot | Follow-up |
| --- | --- | --- |
| OS/build/architecture | `windows.info` | Registry and acquisition metadata |
| Suspicious process or parent | `pslist`, `pstree`, `psscan` | Time validation, cmdline, token |
| User or session | `getsids`, `sessions` | Environment, user hive |
| Remote IP/port | `netscan` | Owner lifetime, cmdline, netstat |
| Open document or named mutex | `handles` | filescan, object identity |
| Startup configuration | `hivelist`, `printkey` | svcscan, scheduled_tasks, actual process evidence |
| Hidden/mapped module | `dlllist`, `ldrmodules`, `vadinfo` | malfind, thread context |
| Recover a file | `filescan`, `dumpfiles` | Correct address type, cache variant, parser and hash |
| Recover text/marker | targeted VAD YARA or strings | Context, source offset, validate surrounding bytes |
| Historical file metadata | `mftscan` | Resident data, disk MFT, timeline |
| Console command | `cmdline`, `cmdscan`, `consoles` | Build support, execution vs history distinction |

## Mini-exercises (no supplied image required)

**Exercise A: parent reuse.** A fictional child starts at 10:00 UTC, reports PPID 900, and the current process 900 started at 10:05 UTC. Is it the child's parent? **Exercise B: missing file.** A filename appears in `filescan`, but recovery fails. What is established? **Exercise C: injection.** A browser has an executable private region. What else would you investigate? **Exercise D: registry.** A user Run value points to an updater. Does this prove execution?

<details><summary>Suggested reasoning</summary>

A: the current process cannot have been the historical parent if times are reliable; look for reused PID or corrupted metadata. B: a file-object name was recovered; cached bytes may be missing, and the object does not establish access or execution by a particular user. C: validate bytes, backing, thread context, module map, runtime/JIT behavior and independent activity. D: it establishes a recovered configuration value; correlate process records and logon/execution evidence.

</details>

## Additional free resources

- [Volatility Foundation sample memory images](https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples) — older samples; verify permissions and provenance.
- [Volatility 3 documentation](https://volatility3.readthedocs.io/) — official API/CLI and plugin reference.
- [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/) — controlled live baselines and process exploration.
- [NIST CFReDS](https://cfreds.nist.gov/) — forensic datasets; inspect individual dataset descriptions for memory availability.

Keep a lab journal with image hash, tool version, command, observed row, interpretation and caveat. The habit transfers to real DFIR work.
