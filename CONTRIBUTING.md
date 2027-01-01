# Contributing

[Roadmap](README.md)

Contributions should improve accuracy, clarity and reproducibility. For a new plugin example, identify the framework version, full plugin path, relevant help output, required inputs, supported image/build and output interpretation. Separate directly observed lab results from hypothetical examples. Include a primary reference and explain false positives or limitations.

Do not commit memory images, recovered credentials, private case data, malware binaries, third-party copyrighted posters or copied challenge solutions. Use synthetic or authorized redacted evidence. Review relative links, headings, code fences, Mermaid diagrams and command order before submitting changes. Keep foundational explanations separate from the plugin manual and link rather than duplicate. License choice remains the repository owner's decision; do not assume third-party material can be relicensed.

Run `python tools/check_docs.py` from the repository root to check local link targets, Markdown fences and basic repository navigation. For Mermaid, also render in GitHub's Markdown preview or a compatible Mermaid CLI; the local checker does not implement the full Mermaid parser.
