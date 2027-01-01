# References and further reading

[Roadmap](../README.md)

## Windows internals and process behavior

- [Microsoft: virtual address spaces](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces) — user/kernel address translation.
- [Microsoft: memory management](https://learn.microsoft.com/en-us/windows/win32/memory/about-memory-management) — virtual memory concepts.
- [Microsoft: Service Host refactoring](https://learn.microsoft.com/en-us/windows/application-management/svchost-service-refactoring) — version-dependent service grouping.
- [Microsoft: Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/) — isolation and authentication context.
- [SANS posters](https://www.sans.org/posters/) and [WinProcs](https://winprocs.dfir.tips/) — useful process-baseline references; verify against comparable Windows builds.
- [Sysinternals](https://learn.microsoft.com/en-us/sysinternals/) — controlled live baselines.

## Memory acquisition and forensic methodology

- [WinPmem](https://github.com/Velocidex/WinPmem), [FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager) and [Magnet DumpIt](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/) — check release-specific capture options and supported platforms.
- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) — integrating forensic techniques into incident response.
- [MITRE ATT&CK](https://attack.mitre.org/) — behavior vocabulary, not a substitute for evidence.
- [The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/) and [PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec) — disk recovery and carving context.

## Volatility 3

The manual targets [Volatility 3 2.28.0](https://volatility3.readthedocs.io/en/v2.28.0/) for reproducibility.

- [Windows plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.html), [malware plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.malware.html) and [registry plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.registry.html).
- [CLI](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.cli.html) and [symbol tables](https://volatility3.readthedocs.io/en/v2.28.0/symbol-tables.html).
- Versioned source for [PsXView](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/malware/psxview.html), [YaraScan](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/yarascan.html), [VadYaraScan](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/vadyarascan.html), [MFT plugins](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/mftscan.html) and [Strings](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/strings.html).

## Volatility 2 and companion tooling

- [Archived Volatility 2 command reference](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference) and [malware command reference](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference-Mal).
- [volx](https://github.com/ABMKAROUI/volx) — companion CLI; see the [integration guide](../tools/volx.md) for limitations.

## Practice and datasets

- [MemLabs](https://github.com/stuxnet999/MemLabs) — guided memory forensics challenges.
- [Volatility sample images](https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples) and [NIST CFReDS](https://cfreds.nist.gov/) — check provenance, permissions and image formats.
- [Practice guide](../practice/README.md) — suggested workflow and exercises.

## Technical verification and limitations

The manual covers selected Windows plugins, not every framework class. The pinned release is a reference baseline rather than a claim of the newest version. Selected command syntax, dependencies and output fields have been checked against upstream documentation and source. Examples and scenarios are illustrative unless explicitly identified as observed lab results. They have not been tested end to end against memory images. Run local `vol -h` and `vol PLUGIN -h`, confirm symbol and build compatibility, and validate procedures in an authorized lab before use in a case.

Process genealogy describes typical relationships rather than a universal boot trace. Compare with a clean system of similar build and configuration. Memory acquisition, recovery and carving depend on the image, tool version and available pages. Missing output is not evidence of absence; correlate findings with other sources.

Original documentation is available under [CC BY 4.0](../LICENSE). Linked third-party materials remain subject to their own terms.
