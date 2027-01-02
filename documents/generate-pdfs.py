#!/usr/bin/env python3
"""Render the simple .ms form sources as standalone A4 PDFs using only Python."""

from pathlib import Path
import re
import textwrap

PAGE_WIDTH = 595
PAGE_HEIGHT = 842
LEFT = 52


def escape_pdf(text):
    return text.encode("cp1252").hex().upper()


def parse_source(path):
    blocks = []
    bold_next = False
    title_next = False
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line.startswith('.\\"'):
            continue
        if line == ".TL":
            title_next = True
        elif line == ".PP":
            continue
        elif line == ".B":
            bold_next = True
        elif line == ".bp":
            blocks.append(("break", "", False))
        elif line:
            is_title = title_next
            blocks.append(("paragraph", line, bold_next or is_title or bool(re.match(r"^\d+\.", line)), is_title))
            title_next = False
            bold_next = False
    return blocks


def wrap_text(text, width):
    return textwrap.wrap(text, width=width, break_long_words=True, break_on_hyphens=False) or [""]


def block_layout(block):
    _, text, bold, *title_flag = block
    is_title = bool(title_flag and title_flag[0])
    size = 15 if is_title else (10.3 if bold else 9.2)
    leading = size + (5 if is_title else 3.3)
    width = 78 if is_title else (92 if bold else 105)
    return wrap_text(text, width), size, leading, is_title


def paginate(blocks):
    pages = [[]]
    y = 752
    for block in blocks:
        if block[0] == "break":
            if pages[-1]:
                pages.append([])
                y = 752
            continue
        lines, _, leading, is_title = block_layout(block)
        next_y = y - (3 if is_title else 5) - leading * len(lines) - (2 if is_title else 1)
        if next_y < 52:
            pages.append([])
            y = 752
            next_y = y - (3 if is_title else 5) - leading * len(lines) - (2 if is_title else 1)
        if next_y < 52:
            raise ValueError(f"Paragraph is too long to fit on one page: {block[1]}")
        pages[-1].append(block)
        y = next_y
    return [page for page in pages if page]


def render_page(blocks, page_number):
    commands = [
        "q",
        f"0.14 0.48 0.38 rg {LEFT} 788 30 3 re f",
        f"0.14 0.48 0.38 rg BT /F2 10 Tf {LEFT + 38} 786 Td <{escape_pdf('CLINIQUE BAOBAB · DAKAR')}> Tj ET",
        f"0.14 0.48 0.38 RG 0.8 w {LEFT} 775 m {PAGE_WIDTH - LEFT} 775 l S",
    ]
    y = 752

    for block in blocks:
        _, text, bold, *title_flag = block
        lines, size, leading, is_title = block_layout(block)
        if y - leading * len(lines) < 52:
            raise ValueError(f"PDF page overflow while rendering paragraph: {text}")
        if is_title:
            y -= 3
        else:
            y -= 5
        font = "F2" if bold else "F1"
        for line in lines:
            commands.append(
                f"0.12 0.20 0.18 rg BT /{font} {size} Tf {LEFT} {y:.1f} Td <{escape_pdf(line)}> Tj ET"
            )
            y -= leading
        y -= 2 if is_title else 1

    commands.extend([
        f"0.45 0.50 0.47 rg BT /F1 8 Tf {LEFT} 34 Td <{escape_pdf(f'Clinique Baobab · Document patient · Page {page_number}')}> Tj ET",
        "Q",
    ])
    return "\n".join(commands).encode("ascii")


def make_pdf(source, destination):
    pages = paginate(parse_source(source))
    page_count = len(pages)
    font_regular = page_count * 2 + 3
    font_bold = font_regular + 1
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
    ]
    page_refs = []
    for index, blocks in enumerate(pages, start=1):
        page_id = len(objects) + 1
        content_id = page_id + 1
        page_refs.append(f"{page_id} 0 R")
        stream = render_page(blocks, index)
        objects.extend([
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
                f"/Resources << /Font << /F1 {font_regular} 0 R /F2 {font_bold} 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii"),
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream",
        ])
    objects[1] = (
        f"<< /Type /Pages /Kids [{' '.join(page_refs)}] /Count {page_count} >>"
    ).encode("ascii")
    objects.extend([
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
    ])

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode("ascii"))
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    destination.write_bytes(output)


document_dir = Path(__file__).parent
make_pdf(document_dir / "questionnaire-patient.ms", document_dir / "questionnaire-patient.pdf")
make_pdf(document_dir / "consentement-donnees-patient.ms", document_dir / "consentement-donnees-patient.pdf")
