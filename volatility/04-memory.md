# 04 — VADs, injection, process memory and YARA

[Manual](README.md) · Previous: [03-network-registry](03-network-registry.md) · Next: [05-files](05-files.md)

Read [process analysis theory](../foundations/05-process-analysis.md) first. Treat executable regions and cross-view inconsistencies as leads. Some malware plugins moved into `windows.malware` in newer versions; use local help.

## `windows.vadinfo.VadInfo`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Walks process VAD trees and presents allocation/mapping attributes.

```bash
vol -f memory.raw windows.vadinfo.VadInfo --pid 4242
```

**Interpret the output:** VAD node offset, start/end virtual addresses, tag, protection, commit charge, private flag and mapped file where available. Protection may not equal current page permissions.

**Investigation:** Find ranges with unusual backing or permissions and compare with the expected image/module map. **CTF pivot:** Identify a suspicious region's address and size.

**Complement with:** malfind, dlllist, memmap.

## `windows.vadwalk.VadWalk`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Walks VAD tree topology with node and linkage metadata.

```bash
vol -f memory.raw windows.vadwalk.VadWalk --pid 4242
```

**Interpret the output:** Node, parent/children or depth depending on renderer, and virtual ranges. Corrupt trees can be incomplete.

**Investigation:** Investigate structure inconsistencies and locate candidate ranges. **CTF pivot:** Confirm a range belongs to a process mapping.

**Complement with:** vadinfo, memmap.

## `windows.malware.malfind.Malfind`

**Status:** Targeted; conditional namespace. **Purpose and mechanism:** Uses VAD and executable-page heuristics to identify potential injected code.

```bash
vol -f memory.raw windows.malware.malfind.Malfind --pid 4242
```

**Interpret the output:** Process/PID, start/end, tag, protection, private/commit fields, notes and bytes/disassembly where available. No match is not proof of no injection.

**Investigation:** Prioritize private executable or modified executable mappings; compare with JIT or known instrumentation. **CTF pivot:** Locate candidate injected code and region address.

**Complement with:** vadinfo, ldrmodules, suspicious_threads.

## `windows.malware.hollowprocesses.HollowProcesses`

**Status:** Conditional namespace/build; direct. **Purpose and mechanism:** Checks for inconsistencies among expected executable image, PEB and mapped VAD/module attributes.

```bash
vol -f memory.raw windows.malware.hollowprocesses.HollowProcesses
```

**Interpret the output:** Process and diagnostic descriptions of anomalous mappings/protections. Read the actual reason rather than counting rows.

**Investigation:** Investigate potential image replacement and validate against known-good files, thread start and page data. **CTF pivot:** Narrow a process-hollowing question to a candidate.

**Complement with:** vadinfo, dlllist, malfind.

## `windows.malware.suspicious_threads.SuspiciousThreads`

**Status:** Conditional build; direct. **Purpose and mechanism:** Looks for thread starts that conflict with expected mapped image characteristics.

```bash
vol -f memory.raw windows.malware.suspicious_threads.SuspiciousThreads
```

**Interpret the output:** Process/thread identifiers, relevant addresses, mapping/path and diagnostic notes depending on version.

**Investigation:** Correlate start addresses with VAD and module maps; missing data and legitimate thunks can affect findings. **CTF pivot:** Find which thread is associated with suspicious executable memory.

**Complement with:** threads, vadinfo, malfind.

## `windows.malware.pebmasquerade.PebMasquerade`

**Status:** Conditional release/build; direct. **Purpose and mechanism:** Checks discrepancies among process identity information from kernel and user-mode structures.

```bash
vol -f memory.raw windows.malware.pebmasquerade.PebMasquerade
```

**Interpret the output:** Process identity, path/name and mismatch diagnostics; short-name truncation and expected architecture differences need review.

**Investigation:** Investigate masquerading without assuming a mismatch proves intentional deception. **CTF pivot:** Find a name/path discrepancy.

**Complement with:** pslist, cmdline, dlllist.

## `windows.memmap.Memmap`

**Status:** Targeted; optional dump. **Purpose and mechanism:** Enumerates mapped pages and can recover mapped bytes for a process.

```bash
vol -f memory.raw windows.memmap.Memmap --pid 4242
```

**Interpret the output:** Virtual address, physical address, size, offset in output dump and file-output status. Dump offsets are not generally identical to virtual addresses.

**Investigation:** Recover a process byte view for offline searching and preserve the mapping report; missing pages may be omitted or padded. **CTF pivot:** Locate bytes or strings in an interesting process.

**Complement with:** vadinfo, strings, dumpfiles.

## `windows.vadyarascan.VadYaraScan`

**Status:** Targeted; rule and optional YARA backend required. **Purpose and mechanism:** Scans process VAD ranges using YARA rules.

```bash
vol -f memory.raw windows.vadyarascan.VadYaraScan --pid 4242 --yara-file lab-marker.yar
```

**Interpret the output:** Offset (process virtual), PID/process, rule, component/string identifier and matched bytes as provided by version. Duplicate mappings may produce repeated hits.

**Investigation:** Test a documented pattern with process context, validate the surrounding bytes and rule specificity. **CTF pivot:** Locate a known benign lab marker or challenge indicator.

**Complement with:** vadinfo, memmap, malfind.

## `yarascan.YaraScan`

**Status:** Conditional backend; rule required. **Purpose and mechanism:** Runs YARA across the layer selected by framework requirements rather than a PID-specific VAD walk.

```bash
vol -f memory.raw yarascan.YaraScan --yara-file lab-marker.yar
```

**Interpret the output:** Offset, rule and matched component/value; record selected layer, do not assume virtual or file offsets.

**Investigation:** Wider search when the owner is unknown; attribute with structured analysis where possible. **CTF pivot:** Find a marker across the available scan layer.

**Complement with:** vadyarascan, strings.

## Safe YARA exercise

Create `lab-marker.yar` in the analysis directory. Use a harmless marker in your own lab process or a supplied challenge indicator; this sample is not a malware signature.

```yara
rule Lab_Marker {
    strings:
        $marker = "AWESOME_MEMORY_LAB_2027" ascii wide
    condition:
        $marker
}
```

Check local help for `--yara-file`, inline-rule options and optional backend support. Do not confuse `windows.vadyarascan` with a generic layer scan. A rule file is an additional input; a scan with no rule is not useful.

## Recovering selected memory

```bash
mkdir -p recovered
vol -f memory.raw -o recovered windows.memmap --pid 4242 --dump > memmap.txt
vol -f memory.raw -o recovered windows.malware.malfind --pid 4242 --dump
```

`malfind --dump` is conditional on local plugin help. `memmap` is not a PE reconstruction. Save hashes and inspect in isolation. VAD-targeted dumping may be available through `vadinfo --dump` in compatible versions; check filtering and size limits to avoid excessive output. See [recovery](../foundations/07-recovery.md).

[Versioned Windows plugin index](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.html) · [Malware plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.malware.html) · [Registry plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.registry.html)
