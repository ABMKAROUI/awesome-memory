# 01 — Introduction to memory forensics

[Roadmap](../README.md) · Next: [Windows memory](02-windows-memory.md)

Memory forensics is the acquisition and interpretation of volatile system state, usually captured from physical RAM. A memory image is a record of bytes, not a ready-made list of processes. A forensic framework uses operating-system data structures to convert those bytes into interpretable artifacts.

## What is in memory?

RAM is fast, normally volatile storage used by the CPU and operating system. It contains executable code, kernel objects, process stacks and heaps, mapped files, portions of the filesystem cache and network buffers. Some data exists only at runtime: decrypted application content, dynamically generated code, connection state and authentication-related material. CPU caches/registers are not generally fully captured by a software RAM imager. Storage-backed paging and hibernation can preserve some memory-derived evidence after shutdown.

| Artifact | Investigative question | Caveat |
| --- | --- | --- |
| Process object | What programs existed? | An exited object can remain in memory |
| Command line | How was a program launched? | User-mode data can be edited or unavailable |
| Network endpoint | Which process was associated with an address? | Does not prove traffic content or direction |
| Mapped region | What code or data was accessible? | Not all pages are resident |
| Registry cache | What configuration was present? | A hive may be partial or stale |
| File object/cache | Can we identify or recover a file? | The name may survive without its bytes |
| Authentication state | Which accounts or sessions were involved? | Extremely sensitive; protected or isolated data may be absent |

## Memory versus disk

| | Memory | Disk |
| --- | --- | --- |
| Typical scope | Runtime state and remnants | Persistent files, logs, metadata |
| Time coverage | Acquisition interval, with residual older data | Often spans longer periods |
| Collection | Live capture or VM snapshot; can change target state | Offline images can often be write-blocked |
| Strength | In-memory code, process context, decrypted data | File history, durable logs, full filesystem structure |
| Weakness | Churn, missing pages, OS-dependent parsing | Deleted/overwritten files, encryption, absent runtime-only data |

Neither tells the complete story. A RAM image may contain older artifacts, and a disk may hold current state. Memory analysis does not prove a file never existed on disk simply because no file was recovered.

## Use cases

- Incident response: characterize suspicious execution, connections and active sessions before shutdown.
- Malware analysis: locate executable regions and correlate them with legitimate or unexpected modules.
- Threat hunting: compare known-good process patterns against observed deviations; search for documented indicators.
- CTFs: identify a process, user, path, timestamp, document or other artifact under a constrained question.
- Recovery: reconstruct accessible file cache or application fragments when the original file is unavailable.

## Image vocabulary

A **physical capture** records ranges of physical memory; a **process dump** records selected user address-space data or a reconstructed executable; a **crash dump** contains data selected by a crash-dump policy. A **VM snapshot** may comprise memory and companion metadata. Raw dumps have little or no container metadata; crash dumps, hibernation files and VM containers need compatible parsing. File extensions alone do not establish format. A pagefile is not a full RAM image. See [acquisition](04-acquisition.md).

A **layer** is a view of bytes or translated addresses. A **symbol table** describes structure layouts, types and symbol addresses for an OS build. An **artifact** is an interpreted observation, such as a process object. An **indicator** is an observation that warrants correlation, not necessarily proof of compromise.

## The workflow

```mermaid
flowchart TD
    A[Authorize and scope] --> B[Acquire and record changes]
    B --> C[Hash and preserve original]
    C --> D[Identify format and kernel]
    D --> E[Enumerate and baseline]
    E --> F[Investigate targeted artifacts]
    F --> G[Correlate independent evidence]
    G --> H[Report confidence and limitations]
```

**Example:** A workstation has an alert about a document opening a script interpreter. Memory could reveal the interpreter's command line, parent process and a connection, but these are not automatically evidence of malicious execution. Disk logs, a recovered document and network telemetry may distinguish a benign automation task from an intrusion.

## Knowledge check

Why capture before reboot? Why does an empty network report not exclude earlier communication? Why is a reconstructed PE not necessarily byte-identical to the original executable? Answer these before moving to [Windows architecture](02-windows-memory.md).
