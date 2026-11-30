"""Low-severity workbook.

Card layout, triage filtering, and localization live in
generate_sast_high_xlsx.generate. This module only selects Low.
"""
from pathlib import Path

from generate_sast_high_xlsx import generate

ROOT = Path(__file__).resolve().parents[1]


def main():
    generate(
        severities=['Low'],
        out_path=ROOT / 'sast_low_vulnerabilities.xlsx',
        languages=['en', 'es'],
        include_inactive=False,
    )


if __name__ == '__main__':
    main()
