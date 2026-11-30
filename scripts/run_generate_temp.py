"""Write the card workbook straight to the temporary xlsx path."""
from pathlib import Path

from generate_sast_high_xlsx import generate

ROOT = Path(__file__).resolve().parents[1]

if __name__ == '__main__':
    generate(
        out_path=ROOT / 'sast_high_vulnerabilities.tmp.xlsx',
        languages=['en', 'es'],
    )
