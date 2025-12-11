import json, collections

data = json.load(open('../sast_findings_summary.json', encoding='utf-8'))

types = collections.defaultdict(list)
for d in data:
    types[d['vulnerabilityType']].append(d)

print('Unique types:', len(types))
for i,(k,v) in enumerate(sorted(types.items(), key=lambda x: -len(x[1]))[:200]):
    sevs = sorted(list(set([r.get('severity') for r in v if r.get('severity') is not None])))
    print(f"{i+1:02d}. {k} (count={len(v)}) sev={sevs}")
