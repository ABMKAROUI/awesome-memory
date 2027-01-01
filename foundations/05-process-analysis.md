# 05 — Process, memory and injection analysis

[Roadmap](../README.md) · Previous: [Acquisition](04-acquisition.md) · Next: [Other artifacts](06-artifacts.md)

## Enumerate, compare, then explain

An active-process list follows kernel links; a pool scan searches allocations resembling process objects. A tree arranges parent identifiers from the active list. The three views answer different questions. A process in the scan but not the list might have exited, been unlinked, been partially overwritten or be a scan artifact. An active-only result might reflect a scanner limitation. Compare object offset in a consistent address space, PID, creation/exit times and thread/address-space plausibility. Do not join on PID alone.

A suspicious process investigation should collect name/path, command line, PPID, timestamps, session, token/SIDs, handles, modules, network and VADs. A short name may truncate; a PEB command line might be spoofed. A parent PID that is absent is not proof of malicious ancestry; pool-scan and logs may recover the historical object. A parent with a creation time later than its child is a strong indication of PID reuse or inconsistency.

## Commands, environment and identity

Process parameters can reveal script filenames, configuration arguments, staging directories and remote-administration context. Look for discrepancies between executable name, full image path and command-line first token. Environment variables such as `USERPROFILE`, `TEMP`, `PATH` and `COMPUTERNAME` provide contextual leads but are mutable and may be missing. Token SIDs are stronger identity evidence than a username string. For example `S-1-5-18` represents Local System; `S-1-5-19` Local Service and `S-1-5-20` Network Service. Domain/local user SIDs require account mapping. A SID in a group list does not mean the group is enabled or that the process exercised a privilege. Thread impersonation can alter effective identity.

## DLLs, mapped files and handles

Loader lists document images the user-mode loader knows about. VAD-backed file mappings can provide a separate view. A module missing from one loader list can be normal during loading/unloading or because of incomplete memory, manual mapping or tampering. Correlate base address, size, path, architecture and backing. Compare to a trusted image of the same version; do not treat every unsigned module as malicious.

A handle is a process-specific reference to a kernel object. Handle values are not globally unique. Types include File, Key, Process, Thread, Event, Mutant (mutex), Section and Token. An open file can locate data even if no longer visible on disk. A named mutex can suggest a malware family or a legitimate single-instance app; correlate with other indicators. An open process handle and its granted access mask are useful when investigating unauthorized access, but do not prove a read or write occurred. Object names may not be resolved or may use device paths.

## VAD analysis and injection indicators

VADs track allocated or mapped virtual ranges; examine start/end, protection, private/shared status, tag, backing file, commit charge and actual readable bytes. Protection recorded in a VAD can differ from page-level state. Common flags:

| Protection | General meaning | Interpretation |
| --- | --- | --- |
| PAGE_READONLY / PAGE_READWRITE | Data access | Normal data; contents may still be suspicious |
| PAGE_EXECUTE_READ | Executable, not normally writable | Normal image code or dynamically generated code |
| PAGE_EXECUTE_READWRITE | Executable and writable | Higher-priority candidate, not proof |
| PAGE_EXECUTE_WRITECOPY | Executable copy-on-write | Common in image mappings; modified page needs comparison |
| PAGE_NOACCESS / PAGE_GUARD | Restricted or guard region | Context matters; do not infer current PTE state solely from VAD |

Injection is unauthorized code executing in another process. DLL-based injection can appear in ordinary loader lists. Reflectively loaded or manually mapped code may not appear there. Process hollowing replaces or alters the expected executable mapping, so compare the PEB image base, VAD backing, executable bytes and thread start addresses. Direct kernel object manipulation can unlink an object without removing all references to it. API redirection and anomalous syscall or thread entry locations can provide complementary evidence, but instrumentation and security products can produce similar signs.

`malfind` uses heuristics to identify executable regions with suspicious attributes, including some modified executable pages. It is not a comprehensive injection detector and can miss ordinary DLL loading or code with different permissions. JIT runtimes, browser engines and security tools can produce legitimate executable private memory. A PE `MZ` signature is neither necessary nor sufficient. A good validation sequence is: inspect VAD metadata, examine bytes/disassembly offline, locate related threads or modules, identify backing, and correlate behavior such as network activity. Record the virtual range and the exact plugin that recovered it.

## YARA and strings

YARA matches byte patterns and logical conditions; a match is an indicator, not attribution. Prefer rules with several independent characteristics and known-good testing. Scan process VADs for context, or kernel/raw byte layers for wider coverage where appropriate. Missing pages and scan boundaries may suppress matches; duplicated shared mappings may repeat them. Strings in memory may be stale, embedded in a document or cached without execution. ASCII and UTF-16LE both matter on Windows. Record physical or virtual provenance rather than reporting an unlocated string as a fact.

## Kernel analysis

Compare loaded-module lists with pool scans, driver objects and unloaded-module records. A driver object and a kernel module describe different things; one module can support multiple devices/objects. SSDT enumeration maps system service addresses to modules/symbols; it does not automatically prove hooks. Inspect callbacks and driver dispatch targets in relation to mapped ranges. Unknown symbols, kernel updates, third-party security drivers and invalid pages can explain apparent anomalies. For suspected rootkits, seek independent acquisition or telemetry because kernel structures themselves may be manipulated.

## Worked scenario (illustrative)

A process named `pdfupdater.exe` has a user-writable path and a parent that has exited. A scan-only parent object suggests a document reader, but the timestamps must be validated. A private executable VAD and a connection to `198.51.100.20` provide independent leads. Recover the relevant file object if available and examine the region offline, compare token/session to the document reader, and use disk or logs to validate the launch. If the file is missing, record the memory evidence and uncertainty instead of claiming a complete malware chain.

See [process plugins](../volatility/02-processes.md), [memory and injection plugins](../volatility/04-memory.md) and [kernel plugins](../volatility/06-kernel-timeline.md).
