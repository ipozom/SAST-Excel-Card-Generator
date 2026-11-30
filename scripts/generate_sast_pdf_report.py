"""Build bilingual SAST PDF reports from the local pipeline outputs.

The writer emits PDF 1.4 with the standard Helvetica fonts. It does not
call an external PDF binary or third-party package. Text is normalized to
Latin-1 / WinAnsi so Spanish accents survive and typographic punctuation
cannot break a content stream.
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

from extract_sast_findings import (
    configure_stdio,
    is_inactive_finding,
    normalize_severity,
)

ROOT = Path(__file__).resolve().parents[1]
METADATA_PATH = ROOT / 'sast_scan_metadata.json'
FINDINGS_PATH = ROOT / 'sast_findings_priority.json'
TOP_FILES_PATH = ROOT / 'sast_top_vulnerable_files.csv'
LOCALES_DIR = ROOT / 'scripts' / 'locales'

DEFAULT_LANGS = ['en', 'es']
CARD_SEVERITIES = ('Critical', 'High', 'Medium', 'Low')
SEVERITY_NAMES = ('Critical', 'High', 'Medium', 'Low', 'Info')
SEVERITY_RANK = {name: index for index, name in enumerate(CARD_SEVERITIES)}
TOP_FILE_ROWS = 20

PAGE_W = 612
PAGE_H = 792
MARGIN_L = 48
MARGIN_R = 48
MARGIN_T = 72
MARGIN_B = 48
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R

NAVY = (0.102, 0.212, 0.376)
INK = (0.12, 0.12, 0.12)
MUTED = (0.33, 0.33, 0.36)
RULE = (0.75, 0.77, 0.80)
HEADER_FILL = (0.90, 0.92, 0.94)
SEVERITY_COLOR = {
    'Critical': (0.62, 0.16, 0.16),
    'High': (0.72, 0.34, 0.10),
    'Medium': (0.62, 0.48, 0.08),
    'Low': (0.20, 0.42, 0.28),
    'Info': (0.30, 0.34, 0.40),
}

_REPLACEMENTS = {
    '\u2014': '-',
    '\u2013': '-',
    '\u2012': '-',
    '\u2212': '-',
    '\u2022': '-',
    '\u2023': '-',
    '\u2043': '-',
    '\u25e6': '-',
    '\u25aa': '-',
    '\u25cf': '-',
    '\u00b7': '-',
    '\u2018': "'",
    '\u2019': "'",
    '\u201a': "'",
    '\u201b': "'",
    '\u201c': '"',
    '\u201d': '"',
    '\u201e': '"',
    '\u00ab': '"',
    '\u00bb': '"',
    '\u2026': '...',
    '\u00a0': ' ',
    '\u200b': '',
    '\u200c': '',
    '\u200d': '',
    '\ufeff': '',
    '\u00ad': '',
    '\u2192': '->',
    '\u2190': '<-',
    '\u00d7': 'x',
    '\u2264': '<=',
    '\u2265': '>=',
}

LABELS = {
    'en': {
        'header': 'SAST Scan Report',
        'subtitle': 'Checkmarx One SAST',
        'unknown_project': 'Unknown project',
        'missing': 'Not available',
        'none': 'None',
        'page': 'Page',
        'of': 'of',
        'project_section': 'Project and scan',
        'project': 'Project',
        'scan_id': 'Scan id',
        'project_id': 'Project id',
        'scan_date': 'Scan date',
        'duration': 'Duration',
        'preset': 'Preset',
        'viewer': 'Viewer link',
        'executive': 'Executive summary',
        'total_results': 'Total results',
        'active_sast': 'Active SAST findings',
        'sast_loc': 'SAST lines of code',
        'sast_files': 'SAST files',
        'sast_density': 'SAST density',
        'severity_section': 'Severity breakdown',
        'severity': 'Severity',
        'active': 'Active',
        'inactive': 'Inactive',
        'services': 'Services',
        'service': 'Service',
        'total': 'Total',
        'files': 'Files',
        'service_legend': 'C Critical, H High, M Medium, L Low, I Info. Counts are active findings.',
        'compliance': 'Compliance',
        'active_findings': 'Active findings',
        'vuln_types': 'Vulnerability types',
        'sca': 'SCA packages',
        'sca_total': 'SCA results',
        'package': 'Package',
        'version': 'Version',
        'results': 'Results',
        'package_severity': 'Severities',
        'top_files': 'Top vulnerable files',
        'file': 'File',
        'showing': 'Showing {shown} of {total}.',
        'api_section': 'Checkmarx One API',
        'criticality': 'Project criticality',
        'engine_files': 'Engine scanned files',
        'engine_loc': 'Engine scanned lines',
        'not_scanned': 'Detected but not scanned',
        'apisec_endpoints': 'API Security endpoints',
        'apisec_risk': 'API Security risk',
        'sca_packages': 'SCA packages',
        'sca_outdated': 'Outdated SCA packages',
        'cards': 'Vulnerability cards',
        'cards_intro': 'Active Critical, High, Medium, and Low findings. One card per vulnerability type.',
        'occurrences_one': 'occurrence',
        'occurrences_many': 'occurrences',
        'clones_one': 'clone group',
        'clones_many': 'clone groups',
        'risk': 'Risk description',
        'impact': 'Potential impact',
        'recs': 'Recommendations',
        'no_cards': 'No active Critical, High, Medium, or Low findings were available.',
        'generic_risk': 'Checkmarx One SAST reported "{name}" ({cwe}). No localized write-up or Checkmarx risk text was available.',
        'notice_metadata': 'sast_scan_metadata.json was not found. Scan totals are omitted.',
        'notice_findings': 'sast_findings_priority.json was not found. Cards use the metadata summary when it is present.',
        'notice_files': 'sast_top_vulnerable_files.csv was not found.',
        'notice_locale': 'Locale file scripts/locales/{lang}.json was not found. Cards use Checkmarx risk text when it is present.',
    },
    'es': {
        'header': 'Informe de escaneo SAST',
        'subtitle': 'Checkmarx One SAST',
        'unknown_project': 'Proyecto desconocido',
        'missing': 'No disponible',
        'none': 'Ninguno',
        'page': 'Página',
        'of': 'de',
        'project_section': 'Proyecto y escaneo',
        'project': 'Proyecto',
        'scan_id': 'Id de escaneo',
        'project_id': 'Id de proyecto',
        'scan_date': 'Fecha de escaneo',
        'duration': 'Duración',
        'preset': 'Preset',
        'viewer': 'Enlace del visor',
        'executive': 'Resumen ejecutivo',
        'total_results': 'Resultados totales',
        'active_sast': 'Hallazgos SAST activos',
        'sast_loc': 'Líneas SAST',
        'sast_files': 'Archivos SAST',
        'sast_density': 'Densidad SAST',
        'severity_section': 'Desglose por severidad',
        'severity': 'Severidad',
        'active': 'Activos',
        'inactive': 'Inactivos',
        'services': 'Servicios',
        'service': 'Servicio',
        'total': 'Total',
        'files': 'Archivos',
        'service_legend': 'C Crítica, H Alta, M Media, L Baja, I Info. Las cifras son hallazgos activos.',
        'compliance': 'Cumplimiento',
        'active_findings': 'Hallazgos activos',
        'vuln_types': 'Tipos de vulnerabilidad',
        'sca': 'Paquetes SCA',
        'sca_total': 'Resultados SCA',
        'package': 'Paquete',
        'version': 'Version',
        'results': 'Resultados',
        'package_severity': 'Severidades',
        'top_files': 'Archivos más vulnerables',
        'file': 'Archivo',
        'showing': 'Se muestran {shown} de {total}.',
        'api_section': 'API de Checkmarx One',
        'criticality': 'Criticidad del proyecto',
        'engine_files': 'Archivos escaneados por el motor',
        'engine_loc': 'Líneas escaneadas por el motor',
        'not_scanned': 'Detectados pero no escaneados',
        'apisec_endpoints': 'Endpoints de API Security',
        'apisec_risk': 'Riesgo de API Security',
        'sca_packages': 'Paquetes SCA',
        'sca_outdated': 'Paquetes SCA desactualizados',
        'cards': 'Fichas de vulnerabilidades',
        'cards_intro': 'Hallazgos activos Critical, High, Medium y Low. Una ficha por tipo de vulnerabilidad.',
        'occurrences_one': 'ocurrencia',
        'occurrences_many': 'ocurrencias',
        'clones_one': 'grupo de clones',
        'clones_many': 'grupos de clones',
        'risk': 'Descripción del riesgo',
        'impact': 'Impacto potencial',
        'recs': 'Recomendaciones',
        'no_cards': 'No hay hallazgos activos Critical, High, Medium o Low.',
        'generic_risk': 'Checkmarx One SAST reportó "{name}" ({cwe}). No hay ficha localizada ni texto de riesgo de Checkmarx.',
        'notice_metadata': 'No se encontró sast_scan_metadata.json. Se omiten los totales del escaneo.',
        'notice_findings': 'No se encontró sast_findings_priority.json. Las fichas usan el resumen de metadatos cuando existe.',
        'notice_files': 'No se encontró sast_top_vulnerable_files.csv.',
        'notice_locale': 'No se encontró scripts/locales/{lang}.json. Las fichas usan el texto de riesgo de Checkmarx cuando existe.',
    },
}


def labels_for(lang):
    return LABELS.get(lang, LABELS['en'])


def pdf_text(value):
    """Map punctuation that WinAnsi cannot encode, then keep Latin-1."""
    text = '' if value is None else str(value)
    for source, target in _REPLACEMENTS.items():
        if source in text:
            text = text.replace(source, target)
    cleaned = []
    for char in text:
        if char in '\t\r\n':
            cleaned.append(' ')
            continue
        code = ord(char)
        if code < 32 or code == 127:
            continue
        cleaned.append(char)
    normalized = ''.join(cleaned)
    return normalized.encode('latin-1', errors='replace').decode('latin-1')


def escape_pdf(text):
    return text.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')


def text_width(text, size, bold):
    width = 0.0
    for char in text:
        if char in ' il.,:;\'|!':
            factor = 0.30
        elif char in 'MW@%&':
            factor = 0.86
        elif char.isupper():
            factor = 0.68
        else:
            factor = 0.52
        if bold:
            factor += 0.04
        width += size * factor
    return width


def _break_token(token, max_width, size, bold):
    if text_width(token, size, bold) <= max_width:
        return [token]
    pieces = []
    current = ''
    for char in token:
        trial = current + char
        if current and text_width(trial, size, bold) > max_width:
            pieces.append(current)
            current = char
        else:
            current = trial
    if current:
        pieces.append(current)
    return pieces or ['']


def wrap_text(text, max_width, size, bold):
    text = pdf_text(text)
    if not text:
        return ['']
    if max_width <= size:
        return _break_token(text, max(max_width, size), size, bold)
    lines = []
    current = ''
    for word in text.split(' '):
        if not word:
            continue
        for piece in _break_token(word, max_width, size, bold):
            trial = piece if not current else f'{current} {piece}'
            if current and text_width(trial, size, bold) > max_width:
                lines.append(current)
                current = piece
            else:
                current = trial
    if current:
        lines.append(current)
    return lines or ['']


def text_op(font, size, x, y, text, rgb):
    red, green, blue = rgb
    safe = escape_pdf(pdf_text(text))
    return (
        f'BT /{font} {size:.2f} Tf {red:.3f} {green:.3f} {blue:.3f} rg '
        f'1 0 0 1 {x:.2f} {y:.2f} Tm ({safe}) Tj ET'
    )


class PdfCanvas:
    """Text canvas that opens a new page when the cursor reaches the footer."""

    def __init__(self):
        self.pages = []
        self.ops = []
        self.y = PAGE_H - MARGIN_T

    @property
    def max_height(self):
        return PAGE_H - MARGIN_T - MARGIN_B

    def new_page(self):
        self.pages.append(self.ops)
        self.ops = []
        self.y = PAGE_H - MARGIN_T

    def ensure(self, height):
        height = min(height, self.max_height)
        if self.ops and self.y - height < MARGIN_B:
            self.new_page()

    def spacer(self, amount):
        self.ensure(amount)
        self.y -= amount

    def fill_rect(self, x, y, width, height, rgb):
        red, green, blue = rgb
        self.ops.append(
            f'{red:.3f} {green:.3f} {blue:.3f} rg {x:.2f} {y:.2f} {width:.2f} {height:.2f} re f'
        )

    def hrule(self):
        self.ensure(10)
        self.y -= 4
        red, green, blue = RULE
        self.ops.append(
            f'{red:.3f} {green:.3f} {blue:.3f} RG 0.6 w '
            f'{MARGIN_L:.2f} {self.y:.2f} m {PAGE_W - MARGIN_R:.2f} {self.y:.2f} l S'
        )
        self.y -= 8

    def paragraph(self, text, size=9, bold=False, color=INK, indent=0, gap=3, leading=None):
        font = 'F2' if bold else 'F1'
        line_gap = leading if leading is not None else size + 3
        lines = wrap_text(text, CONTENT_W - indent, size, bold)
        self.ensure(line_gap * max(1, len(lines)))
        for line in lines:
            self.ops.append(text_op(font, size, MARGIN_L + indent, self.y - size, line, color))
            self.y -= line_gap
        self.y -= gap

    def bullet(self, text, size=9):
        lines = wrap_text(text, CONTENT_W - 16, size, False)
        line_gap = size + 3
        self.ensure(line_gap * max(1, len(lines)))
        for index, line in enumerate(lines):
            prefix = '- ' if index == 0 else '  '
            self.ops.append(text_op('F1', size, MARGIN_L + 8, self.y - size, prefix + line, INK))
            self.y -= line_gap
        self.y -= 1

    def heading(self, text, size=13, color=NAVY):
        self.ensure(size + 12)
        self.y -= 2
        red, green, blue = color
        self.ops.append(
            f'{red:.3f} {green:.3f} {blue:.3f} rg '
            f'{MARGIN_L:.2f} {self.y - size:.2f} 3 {size:.2f} re f'
        )
        self.ops.append(text_op('F2', size, MARGIN_L + 10, self.y - size, text, color))
        self.y -= size + 8

    def key_value(self, label, value, size=9):
        label_width = 158
        value_lines = wrap_text(value, CONTENT_W - label_width - 6, size, False)
        line_gap = size + 3
        self.ensure(line_gap * max(1, len(value_lines)))
        baseline = self.y - size
        self.ops.append(text_op('F2', size, MARGIN_L, baseline, label, NAVY))
        for index, line in enumerate(value_lines):
            self.ops.append(text_op('F1', size, MARGIN_L + label_width, baseline - index * line_gap, line, INK))
        self.y -= line_gap * max(1, len(value_lines)) + 2

    def table(self, headers, rows, widths, size=8):
        leading = size + 3

        def wrapped(cells, bold):
            lines = []
            for cell, width in zip(cells, widths):
                lines.append(wrap_text(cell, max(8, width - 6), size, bold))
            return lines

        def paint(cells, bold, fill):
            cell_lines = wrapped(cells, bold)
            height = max(len(item) for item in cell_lines) * leading + 5
            self.ensure(height)
            if fill:
                self.fill_rect(MARGIN_L, self.y - height, sum(widths), height, fill)
            x = MARGIN_L
            baseline = self.y - size - 2
            font = 'F2' if bold else 'F1'
            for lines, width in zip(cell_lines, widths):
                for index, line in enumerate(lines):
                    self.ops.append(text_op(font, size, x + 3, baseline - index * leading, line, INK))
                x += width
            self.y -= height

        if headers:
            paint(headers, True, HEADER_FILL)
        for row in rows:
            cell_lines = wrapped(row, False)
            height = max(len(item) for item in cell_lines) * leading + 5
            if self.ops and self.y - height < MARGIN_B:
                self.new_page()
                if headers:
                    paint(headers, True, HEADER_FILL)
            paint(row, False, None)

    def finish(self):
        self.pages.append(self.ops)
        return self.pages or [[]]


def _page_chrome(stream, page_no, page_count, header, footer_word, of_word):
    footer = escape_pdf(pdf_text(f'{footer_word} {page_no} {of_word} {page_count}'))
    title = escape_pdf(pdf_text(header))
    chrome = (
        '0.102 0.212 0.376 rg 0 758 612 34 re f '
        f'1 1 1 rg BT /F2 11 Tf 1 0 0 1 48 772 Tm ({title}) Tj ET '
        f'0.35 0.35 0.35 rg BT /F1 8 Tf 1 0 0 1 48 30 Tm ({footer}) Tj ET\n'
    )
    body = '\n'.join(stream)
    return (chrome + body).encode('latin-1', errors='replace')


def build_pdf(pages, header, footer_word, of_word):
    """Assemble a PDF 1.4 document. Object 1 is the catalog."""
    page_count = len(pages)
    page_ids = []
    content_ids = []
    next_id = 6
    for _ in pages:
        page_ids.append(next_id)
        content_ids.append(next_id + 1)
        next_id += 2

    bodies = {
        1: f'<< /Type /Catalog /Pages 2 0 R >>'.encode('ascii'),
        2: (
            f"<< /Type /Pages /Count {page_count} /Kids "
            f"[{' '.join(f'{pid} 0 R' for pid in page_ids)}] >>"
        ).encode('ascii'),
        3: b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
        4: b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>',
        5: b'<< /Title (SAST Scan Report) /Producer (SAST Excel Card Generator) >>',
    }
    for index, stream in enumerate(pages):
        content = _page_chrome(stream, index + 1, page_count, header, footer_word, of_word)
        bodies[content_ids[index]] = (
            f'<< /Length {len(content)} >>\nstream\n'.encode('ascii') + content + b'\nendstream'
        )
        bodies[page_ids[index]] = (
            f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] '
            f'/Contents {content_ids[index]} 0 R /Resources << /Font << '
            f'/F1 3 0 R /F2 4 0 R >> >> >>'
        ).encode('ascii')

    blob = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
    offsets = {0: 0}
    object_count = max(bodies)
    for number in range(1, object_count + 1):
        offsets[number] = len(blob)
        blob.extend(f'{number} 0 obj\n'.encode('ascii'))
        blob.extend(bodies[number])
        blob.extend(b'\nendobj\n')
    xref_at = len(blob)
    blob.extend(f'xref\n0 {object_count + 1}\n'.encode('ascii'))
    blob.extend(b'0000000000 65535 f \n')
    for number in range(1, object_count + 1):
        blob.extend(f'{offsets[number]:010d} 00000 n \n'.encode('ascii'))
    blob.extend(
        (
            f'trailer\n<< /Size {object_count + 1} /Root 1 0 R /Info 5 0 R >>\n'
            f'startxref\n{xref_at}\n%%EOF\n'
        ).encode('ascii')
    )
    return bytes(blob)


def validate_pdf(data):
    if not data.startswith(b'%PDF-1.4'):
        return 'PDF header is missing'
    if not data.rstrip().endswith(b'%%EOF'):
        return 'PDF trailer is missing'
    marker = data.rfind(b'startxref')
    if marker < 0:
        return 'startxref is missing'
    try:
        offset = int(data[marker:].splitlines()[1])
    except (IndexError, ValueError):
        return 'startxref offset is invalid'
    if not data[offset:offset + 4] == b'xref':
        return 'xref offset does not point at the table'
    if not re.search(br'/Type /Page(?!s)', data):
        return 'PDF has no pages'
    return ''


def load_json(path):
    if not path.is_file():
        print(f'WARNING: {path.name} not found')
        return None
    try:
        with path.open('r', encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f'WARNING: could not read {path.name}: {exc}')
        return None


def load_top_files(path, limit):
    if not path.is_file():
        print(f'WARNING: {path.name} not found')
        return [], 0
    try:
        with path.open('r', encoding='utf-8-sig', newline='') as handle:
            rows = list(csv.DictReader(handle))
    except OSError as exc:
        print(f'WARNING: could not read {path.name}: {exc}')
        return [], 0
    return rows[:limit], len(rows)


def load_locale(lang):
    path = LOCALES_DIR / f'{lang}.json'
    if not path.is_file():
        print(f'WARNING: locale file not found: {path}')
        return {}, False
    try:
        with path.open('r', encoding='utf-8') as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f'WARNING: could not read {path.name}: {exc}')
        return {}, False
    return (data if isinstance(data, dict) else {}), True


def show_value(value, missing):
    if isinstance(value, bool) or value is None or value == '':
        return missing
    if isinstance(value, float):
        text = f'{value:.2f}'.rstrip('0').rstrip('.')
        return text or '0'
    return str(value)


def as_items(value):
    if isinstance(value, list):
        items = []
        for item in value:
            items.extend(as_items(item))
        return items
    if not isinstance(value, str):
        return []
    text = value.replace('\u2022', '\n').replace('\r', '\n')
    return [part.strip(' -\t') for part in text.split('\n') if part.strip(' -\t')]


def format_cwe(cwe):
    text = str(cwe or '').strip()
    if not text:
        return 'N/A'
    if text.upper().startswith('CWE-'):
        return 'CWE-' + text.split('-', 1)[1]
    if text.isdigit():
        return f'CWE-{text}'
    return text


def plural(count, one, many):
    return one if count == 1 else many


def usable(block):
    return isinstance(block, dict) and block.get('ok') is not False


def severity_counts(metadata, findings):
    block = {}
    executive = metadata.get('executiveCounts') if isinstance(metadata, dict) else None
    if isinstance(executive, dict) and isinstance(executive.get('sastBySeverity'), dict):
        block = executive['sastBySeverity']
    rows = []
    if any(isinstance(block.get(name), dict) for name in SEVERITY_NAMES):
        for name in SEVERITY_NAMES:
            item = block.get(name) if isinstance(block.get(name), dict) else {}
            rows.append((name, int(item.get('active') or 0), int(item.get('inactive') or 0)))
        return rows
    counts = {name: {'active': 0, 'inactive': 0} for name in SEVERITY_NAMES}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = normalize_severity(finding.get('severity'))
        if severity not in counts:
            continue
        side = 'inactive' if is_inactive_finding(finding) else 'active'
        counts[severity][side] += 1
    return [(name, counts[name]['active'], counts[name]['inactive']) for name in SEVERITY_NAMES]


def breakdown_text(items):
    if not isinstance(items, list):
        return ''
    parts = []
    for item in items:
        if not isinstance(item, dict):
            continue
        level = item.get('level') or item.get('severity') or ''
        value = item.get('value', item.get('counter', ''))
        if level != '' and value not in ('', None):
            parts.append(f'{level} {value}')
    return ', '.join(parts)


def collect_cards(metadata, findings, locale, lang):
    labels = labels_for(lang)
    type_rows = metadata.get('vulnerabilityTypesSummary') if isinstance(metadata, dict) else []
    index = {}
    for row in type_rows or []:
        if not isinstance(row, dict):
            continue
        severity = normalize_severity(row.get('severity'))
        name = (row.get('vulnerabilityType') or '').strip() or 'Unknown'
        if severity in SEVERITY_RANK:
            index[(severity, name)] = row

    counts = {}
    clone_ids = {}
    for finding in findings:
        if not isinstance(finding, dict) or is_inactive_finding(finding):
            continue
        severity = normalize_severity(finding.get('severity'))
        if severity not in SEVERITY_RANK:
            continue
        name = (finding.get('vulnerabilityType') or '').strip() or 'Unknown'
        counts[(severity, name)] = counts.get((severity, name), 0) + 1
        similarity = finding.get('similarityId')
        if similarity not in (None, ''):
            clone_ids.setdefault((severity, name), set()).add(str(similarity))

    keys = set(index) | set(counts)

    def sort_key(key):
        row = index.get(key) or {}
        occurrences = counts.get(key, row.get('activeOccurrences') or 0)
        return (SEVERITY_RANK[key[0]], -int(occurrences or 0), key[1])

    cards = []
    stats = {'locale': 0, 'details': 0, 'generic': 0}
    for key in sorted(keys, key=sort_key):
        row = index.get(key) or {}
        occurrences = counts.get(key)
        if occurrences is None:
            occurrences = int(row.get('activeOccurrences') or 0)
        if not occurrences:
            continue
        clones = row.get('uniqueSimilarityIdsCount')
        if clones in (None, '') :
            clones = len(clone_ids.get(key, ()))
        clones = int(clones or 0)
        details = row.get('vulnerabilityDetails') if isinstance(row.get('vulnerabilityDetails'), dict) else {}
        entry = locale.get(key[1]) if isinstance(locale, dict) else None
        cwe_source = row.get('cweId')
        if cwe_source in (None, ''):
            cwe_source = ''
        cwe = format_cwe(cwe_source)
        title = key[1]
        risk = ''
        impact = []
        recommendations = []
        source = 'generic'
        if isinstance(entry, dict):
            title = (entry.get('title') or key[1]).strip() or key[1]
            risk = (entry.get('risk_description') or '').strip()
            impact = as_items(entry.get('impact'))
            recommendations = as_items(entry.get('recommendations'))
            source = 'locale' if risk else 'generic'
        if not risk:
            risk = str(details.get('risk') or '').strip()
            if risk:
                source = 'details'
        if not impact:
            impact = as_items(details.get('cause'))
        if not recommendations:
            recommendations = as_items(details.get('generalRecommendations'))
        if not risk:
            risk = labels['generic_risk'].format(name=key[1], cwe=cwe)
            source = 'generic'
        stats[source] += 1
        occurrence_word = plural(occurrences, labels['occurrences_one'], labels['occurrences_many'])
        clone_word = plural(clones, labels['clones_one'], labels['clones_many'])
        cards.append({
            'severity': key[0],
            'title': title,
            'meta': f'{key[0]} | {cwe} | {occurrences} {occurrence_word} | {clones} {clone_word}',
            'risk_label': labels['risk'],
            'risk': risk,
            'impact_label': labels['impact'],
            'impact': impact,
            'recs_label': labels['recs'],
            'recommendations': recommendations,
        })
    return cards, stats


def api_rows(metadata, labels):
    enrichment = metadata.get('cxApiEnrichment') if isinstance(metadata, dict) else None
    if not isinstance(enrichment, dict):
        return []
    rows = []
    project = enrichment.get('project') if usable(enrichment.get('project')) else {}
    if isinstance(project, dict) and project.get('criticality') not in (None, ''):
        rows.append((labels['criticality'], show_value(project.get('criticality'), labels['missing'])))
    metrics = enrichment.get('sastMetrics') if usable(enrichment.get('sastMetrics')) else {}
    if isinstance(metrics, dict):
        if metrics.get('totalScannedFilesCount') not in (None, ''):
            rows.append((labels['engine_files'], show_value(metrics.get('totalScannedFilesCount'), labels['missing'])))
        if metrics.get('totalScannedLoc') not in (None, ''):
            rows.append((labels['engine_loc'], show_value(metrics.get('totalScannedLoc'), labels['missing'])))
        detected = metrics.get('fileCountOfDetectedButNotScannedLanguages') or {}
        if isinstance(detected, dict) and detected:
            text = ', '.join(f'{name} ({detected[name]})' for name in sorted(detected))
            rows.append((labels['not_scanned'], text))
    summary = enrichment.get('scanSummary') if usable(enrichment.get('scanSummary')) else {}
    api_sec = summary.get('apiSec') if isinstance(summary, dict) and isinstance(summary.get('apiSec'), dict) else {}
    if api_sec.get('apiSecTotal') not in (None, ''):
        rows.append((labels['apisec_endpoints'], show_value(api_sec.get('apiSecTotal'), labels['missing'])))
    if api_sec.get('riskLevel'):
        rows.append((labels['apisec_risk'], str(api_sec.get('riskLevel'))))
    supply = summary.get('scaSupplyChain') if isinstance(summary, dict) and isinstance(summary.get('scaSupplyChain'), dict) else {}
    if supply.get('totalPackages') not in (None, ''):
        rows.append((labels['sca_packages'], show_value(supply.get('totalPackages'), labels['missing'])))
    if supply.get('outdatedPackages') not in (None, ''):
        rows.append((labels['sca_outdated'], show_value(supply.get('outdatedPackages'), labels['missing'])))
    return rows


def build_report_model(lang, metadata, findings, top_files, top_total, locale, locale_found, input_flags):
    """Localized view of the scan. Missing inputs become notices, not exceptions."""
    labels = labels_for(lang)
    metadata = metadata if isinstance(metadata, dict) else {}
    report = metadata.get('reportMetadata') if isinstance(metadata.get('reportMetadata'), dict) else {}
    scan = metadata.get('scanInformation') if isinstance(metadata.get('scanInformation'), dict) else {}
    code = metadata.get('codebaseMetrics') if isinstance(metadata.get('codebaseMetrics'), dict) else {}
    executive = metadata.get('executiveCounts') if isinstance(metadata.get('executiveCounts'), dict) else {}
    scanner = executive.get('scannerOverview') if isinstance(executive.get('scannerOverview'), dict) else {}
    missing = labels['missing']

    counts = severity_counts(metadata, findings)
    active_total = sum(active for _, active, _inactive in counts)
    notices = []
    if not input_flags.get('metadata'):
        notices.append(labels['notice_metadata'])
    if not input_flags.get('findings'):
        notices.append(labels['notice_findings'])
    if not input_flags.get('files'):
        notices.append(labels['notice_files'])
    if not locale_found:
        notices.append(labels['notice_locale'].format(lang=lang))

    services = []
    for row in metadata.get('serviceBreakdown') or []:
        if not isinstance(row, dict):
            continue
        services.append([
            str(row.get('serviceName') or ''),
            show_value(row.get('Critical'), '0'),
            show_value(row.get('High'), '0'),
            show_value(row.get('Medium'), '0'),
            show_value(row.get('Low'), '0'),
            show_value(row.get('Info'), '0'),
            show_value(row.get('total'), '0'),
            show_value(row.get('vulnerableFiles'), '0'),
        ])

    compliance = []
    for row in metadata.get('complianceSummary') or []:
        if not isinstance(row, dict):
            continue
        types = row.get('vulnerabilityTypes') if isinstance(row.get('vulnerabilityTypes'), list) else []
        compliance.append({
            'heading': str(row.get('standard') or labels['compliance']),
            'lines': [
                f"{labels['active_findings']}: {show_value(row.get('activeFindings'), '0')}",
                f"{labels['vuln_types']}: {', '.join(str(item) for item in types) or labels['none']}",
            ],
        })

    sca = metadata.get('scaSummary') if isinstance(metadata.get('scaSummary'), dict) else {}
    packages = []
    for row in sca.get('packages') or []:
        if not isinstance(row, dict):
            continue
        packages.append([
            str(row.get('packageName') or ''),
            str(row.get('packageVersion') or ''),
            show_value(row.get('totalResults'), '0'),
            breakdown_text(row.get('severityBreakdown')) or labels['none'],
        ])

    file_rows = []
    for row in top_files:
        if not isinstance(row, dict):
            continue
        file_rows.append([
            str(row.get('file') or ''),
            show_value(row.get('total'), '0'),
            show_value(row.get('Critical'), '0'),
            show_value(row.get('High'), '0'),
            show_value(row.get('Medium'), '0'),
            show_value(row.get('Low'), '0'),
            show_value(row.get('Info'), '0'),
        ])

    cards, stats = collect_cards(metadata, findings, locale, lang)
    duration = scan.get('scanDurationSeconds')
    duration_text = missing if duration in (None, '') else f'{show_value(duration, missing)} s'

    sections = [
        {
            'kind': 'kv',
            'title': labels['project_section'],
            'rows': [
                (labels['project'], report.get('projectName') or missing),
                (labels['scan_id'], scan.get('scanId') or missing),
                (labels['project_id'], scan.get('projectId') or missing),
                (labels['scan_date'], report.get('scanDate') or missing),
                (labels['duration'], duration_text),
                (labels['preset'], scan.get('preset') or missing),
                (labels['viewer'], scan.get('viewerLink') or missing),
            ],
        },
        {
            'kind': 'kv',
            'title': labels['executive'],
            'rows': [
                (labels['total_results'], show_value(scanner.get('totalResults'), missing)),
                (labels['active_sast'], str(active_total) if input_flags.get('metadata') or findings else missing),
                (labels['sast_loc'], show_value(code.get('sastScannedLoc'), missing)),
                (labels['sast_files'], show_value(code.get('sastScannedFiles'), missing)),
                (labels['sast_density'], show_value(code.get('sastDensity'), missing)),
            ],
        },
        {
            'kind': 'table',
            'title': labels['severity_section'],
            'headers': [labels['severity'], labels['active'], labels['inactive']],
            'rows': [[name, str(active), str(inactive)] for name, active, inactive in counts],
            'widths': [220, 148, 148],
            'note': '',
        },
    ]
    if services:
        sections.append({
            'kind': 'table',
            'title': labels['services'],
            'headers': [labels['service'], 'C', 'H', 'M', 'L', 'I', labels['total'], labels['files']],
            'rows': services,
            'widths': [156, 36, 36, 42, 36, 36, 50, 124],
            'note': labels['service_legend'],
        })
    if compliance:
        sections.append({'kind': 'blocks', 'title': labels['compliance'], 'blocks': compliance})
    if packages or sca:
        package_section = {
            'kind': 'table',
            'title': labels['sca'],
            'headers': [labels['package'], labels['version'], labels['results'], labels['package_severity']],
            'rows': packages,
            'widths': [210, 90, 60, 156],
            'note': '',
        }
        if sca.get('totalResults') not in (None, ''):
            package_section['note'] = f"{labels['sca_total']}: {show_value(sca.get('totalResults'), missing)}"
        sections.append(package_section)
    if file_rows:
        note = ''
        if top_total > len(file_rows):
            note = labels['showing'].format(shown=len(file_rows), total=top_total)
        sections.append({
            'kind': 'table',
            'title': labels['top_files'],
            'headers': [labels['file'], labels['total'], 'C', 'H', 'M', 'L', 'I'],
            'rows': file_rows,
            'widths': [300, 36, 36, 36, 36, 36, 36],
            'note': note,
        })
    live_rows = api_rows(metadata, labels)
    if live_rows:
        sections.append({'kind': 'kv', 'title': labels['api_section'], 'rows': live_rows})
    sections.append({
        'kind': 'cards',
        'title': labels['cards'],
        'intro': labels['cards_intro'],
        'cards': cards,
        'empty': labels['no_cards'],
    })
    return {
        'lang': lang,
        'header': labels['header'],
        'footer': labels['page'],
        'of': labels['of'],
        'project_name': report.get('projectName') or labels['unknown_project'],
        'subtitle': labels['subtitle'],
        'notices': notices,
        'sections': sections,
        'stats': stats,
    }


def render_model(model):
    pdf = PdfCanvas()
    pdf.paragraph(model['project_name'], size=16, bold=True, color=NAVY, gap=1)
    pdf.paragraph(model['subtitle'], size=10, color=MUTED, gap=2)
    pdf.hrule()
    for notice in model['notices']:
        pdf.paragraph(notice, size=9, color=(0.55, 0.25, 0.12))
    for section in model['sections']:
        pdf.heading(section['title'])
        kind = section['kind']
        if kind == 'kv':
            for label, value in section['rows']:
                pdf.key_value(label, value)
        elif kind == 'table':
            if section['rows']:
                pdf.table(section['headers'], section['rows'], section['widths'])
            if section.get('note'):
                pdf.paragraph(section['note'], size=8, color=MUTED, gap=2)
        elif kind == 'blocks':
            for block in section['blocks']:
                pdf.paragraph(block['heading'], size=10, bold=True, gap=1)
                for line in block['lines']:
                    pdf.paragraph(line, size=9, indent=8, gap=1)
                pdf.spacer(4)
        elif kind == 'cards':
            pdf.paragraph(section['intro'], size=9, color=MUTED)
            if not section['cards']:
                pdf.paragraph(section['empty'])
            for card in section['cards']:
                pdf.ensure(110)
                pdf.heading(card['title'], size=11, color=SEVERITY_COLOR.get(card['severity'], NAVY))
                pdf.paragraph(card['meta'], size=8, color=MUTED, gap=2)
                pdf.paragraph(card['risk_label'], size=9, bold=True, gap=1)
                pdf.paragraph(card['risk'], size=9)
                if card['impact']:
                    pdf.paragraph(card['impact_label'], size=9, bold=True, gap=1)
                    for item in card['impact']:
                        pdf.bullet(item)
                if card['recommendations']:
                    pdf.paragraph(card['recs_label'], size=9, bold=True, gap=1)
                    for item in card['recommendations']:
                        pdf.bullet(item)
                pdf.spacer(6)
        pdf.spacer(6)
    return pdf.finish()


def parse_langs(value):
    langs = []
    for part in str(value or '').split(','):
        code = part.strip().lower()
        if code and code not in langs:
            langs.append(code)
    return langs or list(DEFAULT_LANGS)


def output_paths(langs, out_arg):
    if not out_arg:
        return {lang: ROOT / f'sast_scan_report_{lang}.pdf' for lang in langs}
    out = Path(out_arg)
    if not out.is_absolute():
        out = Path.cwd() / out
    if out.suffix.lower() != '.pdf':
        out = out.with_suffix('.pdf')
    if len(langs) == 1:
        return {langs[0]: out}
    return {lang: out.with_name(f'{out.stem}_{lang}.pdf') for lang in langs}


def write_pdf(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.write_bytes(data)
        return path
    except PermissionError:
        fallback = path.with_name(path.stem + '.tmp.pdf')
        print(f'WARNING: {path.name} is locked. Saving {fallback.name} instead.')
        fallback.write_bytes(data)
        return fallback


def generate(langs, out_arg=None):
    configure_stdio()
    metadata = load_json(METADATA_PATH)
    findings_payload = load_json(FINDINGS_PATH)
    top_files, top_total = load_top_files(TOP_FILES_PATH, TOP_FILE_ROWS)
    findings = findings_payload if isinstance(findings_payload, list) else []
    flags = {
        'metadata': isinstance(metadata, dict),
        'findings': isinstance(findings_payload, list),
        'files': TOP_FILES_PATH.is_file() and bool(top_files or top_total),
    }
    written = []
    for lang in langs:
        locale, locale_found = load_locale(lang)
        model = build_report_model(
            lang,
            metadata if isinstance(metadata, dict) else {},
            findings,
            top_files,
            top_total,
            locale,
            locale_found,
            flags,
        )
        document = build_pdf(render_model(model), model['header'], model['footer'], model['of'])
        problem = validate_pdf(document)
        if problem:
            print(f'ERROR: {lang} PDF is invalid: {problem}')
            return []
        path = write_pdf(output_paths(langs, out_arg)[lang], document)
        pages = len(re.findall(br'/Type /Page(?!s)', document))
        stats = model['stats']
        print(
            f'Wrote {path} ({pages} pages, {len(document)} bytes, '
            f"cards={stats['locale'] + stats['details'] + stats['generic']}, "
            f"locale={stats['locale']}, details_fallback={stats['details']}, generic={stats['generic']})"
        )
        written.append(path)
    return written


def main(argv=None):
    parser = argparse.ArgumentParser(description='Generate bilingual SAST PDF reports from the pipeline outputs')
    parser.add_argument('--langs', default=','.join(DEFAULT_LANGS), help='Comma-separated locale codes. Default: en,es.')
    parser.add_argument('--out', default=None, help='Output .pdf path. Multiple languages append _<lang> before .pdf.')
    args = parser.parse_args(argv)
    written = generate(parse_langs(args.langs), args.out)
    return 0 if written else 1


if __name__ == '__main__':
    sys.exit(main())
