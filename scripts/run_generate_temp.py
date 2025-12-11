from pathlib import Path
import json
from openpyxl import Workbook

ROOT = Path(__file__).resolve().parents[1]
IN_JSON = ROOT / 'sast_findings_priority.json'
OUT_XLSX = ROOT / 'sast_high_vulnerabilities.tmp.xlsx'

def load_findings(path):
    with path.open('r', encoding='utf-8') as fh:
        return json.load(fh)

from generate_sast_high_xlsx import generate

if __name__ == '__main__':
    findings = load_findings(IN_JSON)
    high_findings = [f for f in findings if (f.get('severity') or '').lower() == 'high']

    # Use the generator function in the main module but write to a temporary path
    generate(out_path=OUT_XLSX, languages=['en', 'es'])
