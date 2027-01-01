# awesome-memory

[![Platform: Windows](https://img.shields.io/badge/platform-Windows-0078D4)](foundations/02-windows-memory.md)
[![Volatility: 2 / 3](https://img.shields.io/badge/Volatility-2%20%2F%203-7655B5)](volatility/README.md)
[![Category: DFIR](https://img.shields.io/badge/category-DFIR-20865C)](foundations/01-introduction.md)
[![License: CC BY 4.0](https://img.shields.io/badge/license-CC%20BY%204.0-2675AE)](LICENSE)

**Windows memory forensics — from understanding RAM to explaining evidence.**

A structured learning repository and field reference for Windows memory analysis. Learn how Windows represents processes, connections and other runtime artifacts, then use Volatility to reconstruct what happened. The goal is not to memorize a list of commands: it is to understand the evidence each command can recover, its limitations, and how to corroborate it.

Built for beginners, DFIR learners, CTF players and practitioners who want a reusable investigation workflow. No prior Volatility experience is required; basic Windows and command-line familiarity helps. Use only images you own or are authorized to examine. Memory images can contain private information and malware: keep them out of public repositories.

## Learning roadmap

| Part | Read | Outcome |
| --- | --- | --- |
| I | [Introduction](foundations/01-introduction.md) | Understand volatility, evidence and image types |
| II | [Windows memory architecture](foundations/02-windows-memory.md) | Understand address translation and kernel/user structures |
| III | [Windows processes and genealogy](foundations/03-windows-processes.md) | Recognize normal ancestry and context |
| IV | [Acquisition and preparation](foundations/04-acquisition.md) | Collect and preserve defensible evidence |
| V | [Processes, memory and injection](foundations/05-process-analysis.md) · [Network, registry and activity](foundations/06-artifacts.md) · [Recovery and carving](foundations/07-recovery.md) | Interpret and correlate runtime artifacts |
| VI | [Investigation methodology](foundations/08-methodology.md) | Turn observations into defensible findings |
| VII | [Volatility 3 manual](volatility/README.md) · [Volatility 2 migration](volatility/legacy.md) | Run and interpret targeted plugins |
| VIII | [volx companion](tools/volx.md) | Automate repeatable triage without losing context |
| IX | [Practice and MemLabs](practice/README.md) | Apply the workflow to authorized challenges |

```mermaid
flowchart LR
    A[Learn fundamentals] --> B[Know Windows]
    B --> C[Preserve evidence]
    C --> D[Analyze artifacts]
    D --> E[Correlate and report]
    E --> F[Practice on lab images]
```

## Quick routes

- **First time:** start with Parts I–III, then acquire or download a lab image and install Volatility 3.
- **Investigating an image now:** use the [triage checklist](foundations/08-methodology.md), then the [plugin index](volatility/README.md).
- **CTF:** see the [question-to-artifact guide](practice/README.md) and [volx](tools/volx.md).
- **Need an exact command:** the manual targets Volatility 3 **2.28.0** as a reproducible documentation baseline, not a claim of the latest release. Confirm local plugin help; versions and image support differ.

## How the two projects fit together

This repository explains memory and investigative reasoning. [volx — Volatility 2/3 Extended](https://github.com/ABMKAROUI/volx) is a separate CLI that orchestrates supported Volatility commands, organizes reports and recovers selected artifacts. Learn the underlying plugins first, automate repeated work second, and return to direct Volatility commands whenever you need precise filters or diagnostics.

## References and maintenance

See [sources and technical review notes](reference/sources.md), the [glossary](reference/glossary.md) and [contribution guide](CONTRIBUTING.md). Examples use illustrative names, addresses and PIDs, not alleged results from an actual case. No memory images or third-party poster assets are distributed here.

## License

Original documentation in this repository is licensed under the [Creative Commons Attribution 4.0 International license (CC BY 4.0)](LICENSE). You may share, adapt and reuse it for any purpose, including commercially, with appropriate attribution, a license link and an indication of changes. Suggested attribution: *awesome-memory* by [ABMKAROUI](https://github.com/ABMKAROUI), [source repository](https://github.com/ABMKAROUI/awesome-memory), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Referenced third-party materials, tools and trademarks remain subject to their own terms; this license does not relicense them.

## Ready to practice?

[MemLabs](https://github.com/stuxnet999/MemLabs) offers hands-on memory forensics challenges. Start with Lab 0, work through subsequent labs at your own pace, and keep an investigation journal rather than immediately consulting write-ups. The [practice guide](practice/README.md) provides a spoiler-free approach.
