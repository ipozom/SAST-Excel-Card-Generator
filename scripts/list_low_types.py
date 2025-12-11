import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / 'sast_findings_summary.json'

def main():
    if not IN_JSON.exists():
        print('summary not found:', IN_JSON)
        return
    js = json.load(IN_JSON.open('r', encoding='utf-8'))
    c = Counter()
    examples = defaultdict(list)
    for f in js:
        sev = (f.get('severity') or '').strip().capitalize()
        if sev != 'Low':
            continue
        vt = f.get('vulnerabilityType') or 'Unknown'
        c[vt] += 1
        if len(examples[vt]) < 1:
            examples[vt].append(f)

    print('Low severity types found:', len(c))
    for vt, count in c.most_common():
        ex = examples[vt][0]
        print(f'- {vt}: {count}  sample: source={ex.get("sourceFile")}, line={ex.get("sourceLine")}')

if __name__ == '__main__':
    main()
