"""Check local Markdown links, heading anchors, fences and README reachability."""
from pathlib import Path
import re
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
FILES = sorted(ROOT.rglob('*.md'))
issues = []
links = 0
graph = {p: set() for p in FILES}

def anchors(path):
    seen = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if re.match(r'^#{1,6} ', line):
            a = re.sub(r'[^\w\- ]', '', line.split(' ', 1)[1].lower()).replace(' ', '-')
            n = seen.get(a, 0)
            seen[a] = n + 1
            yield a if not n else f'{a}-{n}'

for file in FILES:
    text = file.read_text(encoding='utf-8')
    if len(re.findall(r'^```', text, re.M)) % 2:
        issues.append(f'{file.relative_to(ROOT)}: unbalanced code fences')
    prose = re.sub(r'^```[^\n]*\n.*?^```[^\n]*$', '', text, flags=re.M | re.S)
    for href in re.findall(r'\]\(([^)]+)\)', prose):
        if re.match(r'^[a-z]+:', href, re.I):
            continue
        links += 1
        name, _, fragment = unquote(href).partition('#')
        target = (file.parent / name).resolve() if name else file
        if not target.is_relative_to(ROOT) or not target.exists():
            issues.append(f'{file.relative_to(ROOT)}: broken link {href}')
        elif target in graph:
            graph[file].add(target)
            if fragment and fragment not in set(anchors(target)):
                issues.append(f'{file.relative_to(ROOT)}: missing anchor {href}')
seen = set()
stack = [ROOT / 'README.md']
while stack:
    p = stack.pop()
    if p not in seen:
        seen.add(p)
        stack.extend(graph.get(p, ()))
for p in sorted(set(FILES) - seen):
    issues.append(f'{p.relative_to(ROOT)}: not reachable from README')
print(f'{len(FILES)} Markdown pages, {links} local links, {len(issues)} issues')
for issue in issues:
    print(issue)
raise SystemExit(bool(issues))
