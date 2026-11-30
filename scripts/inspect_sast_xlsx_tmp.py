"""Inspect the temporary workbook written when the main xlsx is locked."""
import sys
from pathlib import Path

import inspect_sast_xlsx

ROOT = Path(__file__).resolve().parents[1]


def main():
    path = ROOT / 'sast_high_vulnerabilities.tmp.xlsx'
    return inspect_sast_xlsx.inspect(path)


if __name__ == '__main__':
    sys.exit(main())
