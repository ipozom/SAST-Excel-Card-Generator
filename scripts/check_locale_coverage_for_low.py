import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUMMARY = ROOT / 'sast_findings_summary.json'
EN = ROOT / 'scripts' / 'locales' / 'en.json'
ES = ROOT / 'scripts' / 'locales' / 'es.json'

def low_types():
    js = json.load(SUMMARY.open('r', encoding='utf-8'))
    types = set()
    for f in js:
        if (f.get('severity') or '').strip().capitalize() == 'Low':
            types.add(f.get('vulnerabilityType') or 'Unknown')
    return types

def missing(locale_path, types):
    if not locale_path.exists():
        return types
    locale = json.load(locale_path.open('r', encoding='utf-8'))
    return set(t for t in types if t not in locale)

def main():
    types = low_types()
    print('Total low types:', len(types))
    missing_en = missing(EN, types)
    missing_es = missing(ES, types)
    print('Missing in en.json:', len(missing_en))
    for t in sorted(missing_en):
        print(' -', t)
    print('Missing in es.json:', len(missing_es))
    for t in sorted(missing_es):
        print(' -', t)

if __name__ == '__main__':
    main()
