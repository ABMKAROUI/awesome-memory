# 08 — Investigation methodology

[Roadmap](../README.md) · Previous: [Recovery](07-recovery.md) · Next: [Volatility manual](../volatility/README.md)

## Start with a question, not a plugin list

Write down what you know (host, alert, capture interval, user, suspected activity) and what you need to establish. If the image is unfamiliar, first determine format, platform, build and time context. A plugin failure is a finding about the analysis process, not proof that the artifact is absent.

```mermaid
flowchart TD
    A[Verify image and identify OS] --> B[Inventory active and residual processes]
    B --> C[Baseline ancestry, token, path and time]
    C --> D[Prioritize anomalies]
    D --> E[Investigate modules, handles, VADs and endpoints]
    E --> F[Recover targeted files or registry evidence]
    F --> G[Build timeline and test alternatives]
    G --> H{Sufficient corroboration?}
    H -->|No| D
    H -->|Yes or evidence exhausted| I[Report findings and uncertainty]
```

## Triage checklist

- [ ] Record authorization, evidence identifiers, acquisition metadata and SHA-256; work on a verified copy.
- [ ] Record framework release, exact commands, output directory, symbol setup and any errors.
- [ ] Run system info; check plausible architecture, kernel base, system time and image format.
- [ ] Compare active process list, scan and tree. Identify sessions, historical parents and duplicate/reused PIDs.
- [ ] Build a baseline using [Windows genealogy](03-windows-processes.md) and a comparable clean host if available.
- [ ] Review command lines, service configuration, token identity and network endpoints.
- [ ] Choose suspicious processes using several anomalies; record a hypothesis and alternative explanations.
- [ ] Pivot to modules, VADs, threads, handles and file objects as relevant; recover only needed artifacts.
- [ ] Validate with independent evidence (disk, event logs, EDR, network, known-good binaries).
- [ ] Normalize timestamps, document missing data and preserve both positive and negative/error results.
- [ ] Hash derivatives and document conclusions, confidence and recommended next evidence.

For repetitive triage, [volx](../tools/volx.md) can generate multiple reports. For decisive queries, run the specific Volatility plugin and save complete output, including errors; a wrapper may discard small outputs.

## Example investigation (fictional)

Question: Did a document launch suspicious software? The initial list contains an Office process and a short-lived script process. The tree suggests ancestry but the historical parent is absent. A scan identifies a candidate parent with a matching lifetime. The script's command line references a temporary file; a file object and a network endpoint appear in memory.

| Observation | Hypothesis | Alternative / validation |
| --- | --- | --- |
| Interpreter under Office | Document-triggered execution | Approved add-in/automation; inspect command line and logs |
| Parent absent from active list | Historical parent exited | PID reuse or scanner artifact; compare creation/exit times |
| File in Temp | Staging | Normal updater; recover and verify signer/content |
| Executable private VAD | Possible injection | JIT or instrumentation; inspect backing, bytes, threads |
| Remote endpoint | Possible external communication | Shared infrastructure or legitimate update; check logs and DNS |

A defensible report might state that the interpreter was observed with a particular parent ID and launch path, that independent file and network evidence supports a suspected execution chain, and that the original document and network logs are still needed to determine intent. Avoid declaring a complete infection or exfiltration from an IP and one process name.

## Timeline reconstruction

Preserve raw timestamps and their source/timezone, then normalize to UTC. Use process creation and exit, network creation, registry last-write, MFT timestamps and file metadata when available. Distinguish event time, capture time and analysis time. A registry key modification is not necessarily execution; a connection timestamp is not transfer completion; a residual object may predate capture. Correlate intervals rather than assuming exact synchronization across sources.

## ATT&CK as vocabulary, not proof

Map observations only when the underlying behavior is supported. Examples: T1059 command/script interpreter, T1055 process injection, T1036 masquerading, T1547.001 registry startup, T1543.003 Windows service, T1053.005 scheduled task, T1047 WMI, T1021.001 RDP, T1021.002 SMB, T1021.006 WinRM, T1218.011 Rundll32, T1003 OS credential dumping, T1071 application-layer protocol, T1560 archive collected data. A process name, mutex or port is not itself an ATT&CK technique. Consult [MITRE ATT&CK](https://attack.mitre.org/) for current definitions.

## Finding template

| Field | Example content (illustrative) |
| --- | --- |
| Finding ID | F-001 |
| Question | Is the process lineage consistent with normal behavior? |
| Evidence | Image SHA-256; plugin/version; PID plus object address; exact raw row or artifact path |
| Observation | State what was directly parsed, with UTC timestamp if available |
| Interpretation | Explain the inference and why it matters |
| Alternatives | Benign explanation, incomplete pages, symbol mismatch, PID reuse |
| Corroboration | Independent artifacts, not just another view of the same list |
| Confidence | Low / medium / high with rationale |
| Next step | Specific evidence needed to resolve uncertainty |

Common beginner mistakes: using the first suggested Vol2 profile without validation; interpreting `psscan` as a hidden-process list; assuming every `svchost` is benign or every RWX page is malware; confusing physical and virtual offsets; treating recovered strings as executed commands; relying on a wrapper's missing output; overwriting earlier reports; and publishing sensitive artifacts. Keep an evidence log and revisit the hypothesis as results change.
