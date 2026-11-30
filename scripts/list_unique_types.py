import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUMMARY = ROOT / 'sast_findings_summary.json'


def main():
    if not SUMMARY.exists():
        print('summary not found:', SUMMARY)
        return 1
    data = json.loads(SUMMARY.read_text(encoding='utf-8'))
    types = collections.defaultdict(list)
    for row in data:
        types[row.get('vulnerabilityType')].append(row)

    print('Unique types:', len(types))
    ranked = sorted(types.items(), key=lambda item: -len(item[1]))
    for index, (name, rows) in enumerate(ranked[:200], start=1):
        sevs = sorted({r.get('severity') for r in rows if r.get('severity')})
        print(f'{index:02d}. {name} (count={len(rows)}) sev={sevs}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
