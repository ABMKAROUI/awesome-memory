# Sources, scope and technical review

[Roadmap](../README.md)

## Primary references

| Topic | Reference |
| --- | --- |
| Volatility 3 baseline | [2.28.0 documentation](https://volatility3.readthedocs.io/en/v2.28.0/) · [Windows plugin index](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.html) · [Malware namespace](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.malware.html) · [Registry namespace](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.registry.html) |
| Volatility 2 | [Archived command reference](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference) |
| Windows architecture | [Microsoft virtual address spaces](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces) · [Memory management](https://learn.microsoft.com/en-us/windows/win32/memory/about-memory-management) |
| Process behavior | [SANS posters](https://www.sans.org/posters/) · [WinProcs](https://winprocs.dfir.tips/) · [Service Host refactoring](https://learn.microsoft.com/en-us/windows/application-management/svchost-service-refactoring) |
| Authentication context | [Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/) |
| Methodology | [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) · [MITRE ATT&CK](https://attack.mitre.org/) |
| Companion | [volx README and source](https://github.com/ABMKAROUI/volx) |
| Practice | [MemLabs](https://github.com/stuxnet999/MemLabs) |

## Scope and verification status

The manual is a curated guide to Windows-focused plugins, not exhaustive API documentation. Plugin availability was compared with the 2.28.0 documentation index, and selected syntax with upstream documentation/source. The reference release was selected for repeatability; newer releases may change names, options and output. No memory image was supplied for end-to-end command execution, and Volatility was not installed in the authoring environment. Plugin output fields are descriptive, not fabricated transcripts. Run local `vol -h` and plugin `-h` before each version-specific workflow. External carving utilities and acquisition procedures are version-dependent; validate in a lab before a real case.

The process genealogy diagram is a new Mermaid reconstruction of typical relationships, not a universal boot trace. The original diagram's Idle-to-System relationship was removed, per-session temporary smss branches added, and conditional relationships separated. Review on comparable Windows builds. The supplied SANS poster (Rob Lee and Mike Pilkington, 2024, DFPS_FOR508_v4.11_0624) remains copyrighted; it is not copied into this repository.

Source notes were rewritten and extended rather than republished. Important corrections include: raw memory captures may be incomplete; Volatility does not acquire RAM; Vol3 symbol resolution is not OS-independent automatic detection; scan-only processes can be exited rather than hidden; `filescan` offsets vary by tool/layer; UserAssist counts are not minutes; generic YARA and process VAD scanning are distinct; and legacy browser plugins are not built-in modern browser parsers. File carving is distinguished from disk filesystem recovery. Authentication artifacts are addressed from a defensive evidence-handling and identity perspective, without operational secret extraction procedures.

## Source coverage map

The private export was used as a starting point; the following map records how its major subjects were reorganized, without redistributing the original files or application-specific metadata.

| Exported source | Integrated in | Review decision |
| --- | --- | --- |
| Memory Analysis Introduction | [Introduction](../foundations/01-introduction.md), [architecture](../foundations/02-windows-memory.md) | Distinguish acquisition, runtime evidence, nonresident pages and limitations |
| Windows Memory & Processes | [Architecture](../foundations/02-windows-memory.md), [process analysis](../foundations/05-process-analysis.md), [methodology](../foundations/08-methodology.md) | Replace brittle whitespace parsing and PID-only joins with contextual comparison |
| Core Windows Processes (nested ZIP, note and diagram) | [Genealogy](../foundations/03-windows-processes.md) | Expand session/service roles and distinguish conditional ancestry |
| Memory Acquisition Fundamentals | [Acquisition](../foundations/04-acquisition.md) | Focus on Windows and VM evidence; summarize other platforms; reject universal compatibility claims |
| Different memory Foren new concepts | [Process analysis](../foundations/05-process-analysis.md), [artifacts](../foundations/06-artifacts.md), [recovery](../foundations/07-recovery.md), [Volatility manual](../volatility/README.md) | Preserve investigative themes (mail, WebDAV, SIDs, missing parents, network reputation, persistence, MFT, archive staging, remote access, mutexes and injection); distinguish observations from conclusions |
| File Carving — Forensic Manual & Cheatsheet | [Recovery](../foundations/07-recovery.md) | Retain carver selection, offset arithmetic, validation and disk-specific TSK workflow |
| volatility cheatsheet | [Manual](../volatility/README.md), [legacy migration](../volatility/legacy.md) | Separate Vol2/Vol3 syntax and deprecated or third-party plugins |
| SANS DFPS FOR508 poster (2024) | [Genealogy](../foundations/03-windows-processes.md), [methodology](../foundations/08-methodology.md) | Use as background reference; do not redistribute copyrighted original |
