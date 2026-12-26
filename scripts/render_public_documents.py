#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

from __future__ import annotations

import html
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import markdown
from bs4 import BeautifulSoup
from bs4.element import NavigableString, Tag
from reportlab.graphics.shapes import Circle, Drawing, Ellipse, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    ListFlowable,
    ListItem,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents


ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "docs" / "whitepaper"
WHITEPAPER_SOURCE = SOURCE_DIR / "ATHO_WHITE_PAPER.md"
WHITEPAPER_PDF = ROOT / "ATHO_WHITE_PAPER.pdf"
SPECIFICATION_SOURCE = SOURCE_DIR / "ATHO_TECHNICAL_SPECIFICATION.md"
SPECIFICATION_PDF = ROOT / "ATHO_TECHNICAL_SPECIFICATION.pdf"

AUTHOR = "Ghost Genull"
CONTACT = "genull@proton.me"
SPECIFICATION_TAGLINE = "Protocol Architecture, Consensus Rules, and Reference Implementation"
WHITEPAPER_TAGLINE = "A Post-Quantum-Aware Peer-to-Peer Electronic Cash System"


def document_revision(source: Path, label: str) -> str:
    match = re.search(
        rf"^\*\*{re.escape(label)} \| ([^*]+)\*\*$",
        source.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    if match is None:
        raise RuntimeError(f"{label.lower()} revision header is missing or malformed")
    return match.group(1)


WHITEPAPER_REVISION = document_revision(WHITEPAPER_SOURCE, "White Paper")
SPECIFICATION_REVISION = document_revision(
    SPECIFICATION_SOURCE, "Technical Specification"
)
RELEASE_NOTICE = (
    "Software status: Atho Launch V1 is experimental software."
)

HEADER_COLOR = colors.HexColor("#5f665f")
TABLE_HEADER_BG = colors.HexColor("#171717")
TABLE_ROW_ALT = colors.HexColor("#f1f2ef")
BOX_FILL = colors.HexColor("#fbfbfa")
BOX_STROKE = colors.HexColor("#111111")
ARROW_STROKE = colors.HexColor("#111111")


@dataclass(frozen=True)
class FigureSpec:
    heading: str
    label: str
    title: str


WHITEPAPER_FIGURES = [
    FigureSpec("4.3. Atho System Overview", "Figure 1.", "Atho System Overview"),
    FigureSpec("5.1. Atho Node Architecture", "Figure 2.", "Atho Node Architecture"),
    FigureSpec(
        "9.1. Transaction Signing and Verification Flow",
        "Figure 3.",
        "Atho Transaction Signing and Verification Flow",
    ),
    FigureSpec("9.2. Transaction Lifecycle", "Figure 4.", "Transaction Lifecycle"),
    FigureSpec(
        "11.2. Adaptive Block-Limit Epoch Flow",
        "Figure 5.",
        "Adaptive Block-Limit Growth Under Sustained Demand",
    ),
    FigureSpec(
        "13.5. Cadence-Derived Issuance Through Year 150",
        "Figure 6.",
        "Atho Emission Simulation Through Year 150",
    ),
    FigureSpec(
        "13.8. Optional Tips and Transaction Anti-Spam Policy",
        "Figure 7.",
        "Transaction Admission Cost Components",
    ),
    FigureSpec("14.1. Mempool Admission Flow", "Figure 8.", "Mempool Admission Flow"),
    FigureSpec("15.1. Block Validation Pipeline", "Figure 9.", "Block Validation Pipeline"),
    FigureSpec(
        "15.2. Validation Pipeline and Parallel Work Distribution",
        "Figure 10.",
        "Validation Pipeline and Parallel Work Distribution",
    ),
    FigureSpec(
        "16.1. Node Sync and Block Propagation Flow",
        "Figure 11.",
        "Node Sync and Block Propagation Flow",
    ),
    FigureSpec("17.1. Hybrid Storage Commit Model", "Figure 12.", "Hybrid Storage Commit Model"),
    FigureSpec("18.1. Wallet-to-Node Interaction", "Figure 13.", "Wallet-to-Node Interaction"),
    FigureSpec(
        "27.3. Upgrade Lifecycle and Release Gates",
        "Figure 14.",
        "Atho Fixed-Height Network Upgrade Lifecycle",
    ),
    FigureSpec("8.6. Equal Features and Measured Tradeoffs", "Figure 15.", "One Wallet, Two Peer Signature Profiles"),
    FigureSpec("29.5. Exact serialization and fees", "Figure 16.", "Profile Sizes and Fees, Not Security Rankings"),
]

WHITEPAPER_TABLES = [
    "Table 1. Technical Overview of Current Code Parameters",
    "Table 2. Why Rust Fits Atho Core Infrastructure",
    "Table 3. Rust Design Requirements for Atho Core Infrastructure",
    "Table 4. Post-Quantum Security Comparison",
    "Table 5. Signature-Profile Validation Failure Cases",
    "Table 6. UTXO Validation Rules",
    "Table 7. Mining Components and Responsibilities",
    "Table 8. Monetary Policy Constants and Current Consensus Values",
    "Table 9. Selected Emission Checkpoints Through Year 150",
    "Table 10. Consensus-Critical Invalid Cases",
    "Table 11. Address Design Tradeoffs",
    "Table 12. Atho Threat Model",
    "Table 13. Required Test Coverage Matrix",
    "Table 14. Consensus-Critical Rust Review Standards",
    "Table 15. Atho Version Domains",
    "Table 16. Network Upgrade Classes",
    "Table 17. Protocol Constants by Network",
    "Table 18. Code Reference Map",
    "Table 19. Public Documentation Coverage Map",
]

KEYWORDS = (
    "Atho, Falcon-512, SLH-DSA-SHAKE-128s, FIPS 205, SHA3-384, proof-of-work, public UTXO, Rust, "
    "post-quantum cryptography, payment network, digital money"
)

def base_styles():
    sheet = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle(
            "TitlePageTitle",
            parent=sheet["Title"],
            fontName="Times-Bold",
            fontSize=24,
            leading=28,
            alignment=TA_CENTER,
            spaceAfter=0.14 * inch,
            textColor=colors.black,
        ),
        "subtitle": ParagraphStyle(
            "TitlePageSubtitle",
            parent=sheet["Title"],
            fontName="Times-Italic",
            fontSize=15.5,
            leading=19,
            alignment=TA_CENTER,
            spaceAfter=0.22 * inch,
        ),
        "title_meta": ParagraphStyle(
            "TitlePageMeta",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=11,
            leading=14,
            alignment=TA_CENTER,
            spaceAfter=0.045 * inch,
        ),
        "title_label": ParagraphStyle(
            "TitlePageLabel",
            parent=sheet["BodyText"],
            fontName="Times-Bold",
            fontSize=10,
            leading=12,
            alignment=TA_CENTER,
            spaceAfter=0.12 * inch,
        ),
        "title_notice": ParagraphStyle(
            "TitlePageNotice",
            parent=sheet["BodyText"],
            fontName="Times-Italic",
            fontSize=9.5,
            leading=12.2,
            alignment=TA_LEFT,
            leftIndent=0.55 * inch,
            rightIndent=0.55 * inch,
            spaceBefore=0.15 * inch,
            spaceAfter=0.2 * inch,
        ),
        "paper_heading": ParagraphStyle(
            "PaperHeading",
            parent=sheet["Heading1"],
            fontName="Times-Bold",
            fontSize=15,
            leading=17.5,
            alignment=TA_CENTER,
            spaceBefore=0.16 * inch,
            spaceAfter=0.08 * inch,
            keepWithNext=True,
        ),
        "subheading": ParagraphStyle(
            "PaperSubheading",
            parent=sheet["Heading2"],
            fontName="Times-Bold",
            fontSize=11.6,
            leading=13.4,
            alignment=TA_LEFT,
            spaceBefore=0.1 * inch,
            spaceAfter=0.035 * inch,
            keepWithNext=True,
        ),
        "subsubheading": ParagraphStyle(
            "PaperSubsubheading",
            parent=sheet["Heading3"],
            fontName="Times-BoldItalic",
            fontSize=10.7,
            leading=12.6,
            alignment=TA_LEFT,
            spaceBefore=0.08 * inch,
            spaceAfter=0.025 * inch,
            keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "PaperBody",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=10.65,
            leading=13.9,
            alignment=TA_JUSTIFY,
            firstLineIndent=0.18 * inch,
            spaceAfter=0.05 * inch,
        ),
        "body_no_indent": ParagraphStyle(
            "PaperBodyNoIndent",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=10.65,
            leading=13.9,
            alignment=TA_LEFT,
            firstLineIndent=0,
            spaceAfter=0.05 * inch,
        ),
        "appendix_legend": ParagraphStyle(
            "AppendixLegend",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=10.65,
            leading=13,
            alignment=TA_LEFT,
            firstLineIndent=0.18 * inch,
            spaceAfter=0.035 * inch,
        ),
        "bullet": ParagraphStyle(
            "PaperBullet",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=10.45,
            leading=13.5,
            leftIndent=0.16 * inch,
            firstLineIndent=0,
            spaceAfter=0.025 * inch,
        ),
        "caption_label": ParagraphStyle(
            "CaptionLabel",
            parent=sheet["BodyText"],
            fontName="Times-Bold",
            fontSize=10.5,
            leading=12,
            spaceBefore=0.055 * inch,
            spaceAfter=0.01 * inch,
        ),
        "caption_title": ParagraphStyle(
            "CaptionTitle",
            parent=sheet["BodyText"],
            fontName="Times-Italic",
            fontSize=10.5,
            leading=12,
            spaceAfter=0.055 * inch,
        ),
        "figure_caption": ParagraphStyle(
            "FigureCaption",
            parent=sheet["BodyText"],
            fontName="Times-Italic",
            fontSize=9.9,
            leading=12.2,
            alignment=TA_CENTER,
            spaceBefore=0.03 * inch,
            spaceAfter=0.08 * inch,
        ),
        "pre": ParagraphStyle(
            "PaperPre",
            parent=sheet["Code"],
            fontName="Courier",
            fontSize=8.9,
            leading=10.8,
            leftIndent=0.1 * inch,
            rightIndent=0.1 * inch,
            spaceBefore=0.03 * inch,
            spaceAfter=0.07 * inch,
        ),
        "toc_heading": ParagraphStyle(
            "TOCHeading",
            parent=sheet["Heading1"],
            fontName="Times-Bold",
            fontSize=16.5,
            leading=19,
            alignment=TA_CENTER,
            spaceBefore=0.14 * inch,
            spaceAfter=0.14 * inch,
        ),
        "toc_entry": ParagraphStyle(
            "TOCEntry",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=10.5,
            leading=12.8,
            leftIndent=0.08 * inch,
            firstLineIndent=0,
        ),
        "list_page_entry": ParagraphStyle(
            "ListPageEntry",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=10.5,
            leading=12.8,
            spaceAfter=0.03 * inch,
        ),
        "whitepaper_title": ParagraphStyle(
            "WhitePaperTitle",
            parent=sheet["Title"],
            fontName="Times-Roman",
            fontSize=17.5,
            leading=21,
            alignment=TA_CENTER,
            spaceAfter=0.15 * inch,
            textColor=colors.black,
        ),
        "whitepaper_author": ParagraphStyle(
            "WhitePaperAuthor",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=10.5,
            leading=12.5,
            alignment=TA_CENTER,
            spaceAfter=0,
        ),
        "whitepaper_revision": ParagraphStyle(
            "WhitePaperRevision",
            parent=sheet["BodyText"],
            fontName="Times-Italic",
            fontSize=9,
            leading=11,
            alignment=TA_CENTER,
            spaceBefore=0.04 * inch,
            spaceAfter=0,
        ),
        "whitepaper_abstract": ParagraphStyle(
            "WhitePaperAbstract",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=9.5,
            leading=11.6,
            alignment=TA_JUSTIFY,
            leftIndent=0.46 * inch,
            rightIndent=0.46 * inch,
            firstLineIndent=0,
            spaceBefore=0,
            spaceAfter=0.15 * inch,
        ),
        "whitepaper_heading": ParagraphStyle(
            "WhitePaperHeading",
            parent=sheet["Heading1"],
            fontName="Times-Bold",
            fontSize=12,
            leading=14,
            alignment=TA_CENTER,
            spaceBefore=0.11 * inch,
            spaceAfter=0.055 * inch,
            keepWithNext=True,
        ),
        "whitepaper_subheading": ParagraphStyle(
            "WhitePaperSubheading",
            parent=sheet["Heading2"],
            fontName="Times-Bold",
            fontSize=10,
            leading=12,
            alignment=TA_LEFT,
            spaceBefore=0.08 * inch,
            spaceAfter=0.025 * inch,
            keepWithNext=True,
        ),
        "whitepaper_body": ParagraphStyle(
            "WhitePaperBody",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=9.5,
            leading=11.6,
            alignment=TA_JUSTIFY,
            firstLineIndent=0.18 * inch,
            spaceAfter=0.035 * inch,
        ),
        "whitepaper_body_no_indent": ParagraphStyle(
            "WhitePaperBodyNoIndent",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=9.5,
            leading=11.6,
            alignment=TA_JUSTIFY,
            firstLineIndent=0,
            spaceAfter=0.035 * inch,
        ),
        "whitepaper_bullet": ParagraphStyle(
            "WhitePaperBullet",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=9.5,
            leading=11.6,
            alignment=TA_LEFT,
            firstLineIndent=0,
            spaceAfter=0.015 * inch,
        ),
        "whitepaper_pre": ParagraphStyle(
            "WhitePaperPre",
            parent=sheet["Code"],
            fontName="Courier",
            fontSize=7.6,
            leading=9.2,
            leftIndent=0.22 * inch,
            rightIndent=0.12 * inch,
            spaceBefore=0.025 * inch,
            spaceAfter=0.055 * inch,
        ),
        "whitepaper_equation": ParagraphStyle(
            "WhitePaperEquation",
            parent=sheet["Code"],
            fontName="Courier",
            fontSize=8.3,
            leading=10.2,
            alignment=TA_CENTER,
            leftIndent=0.18 * inch,
            rightIndent=0.18 * inch,
            spaceBefore=0.035 * inch,
            spaceAfter=0.06 * inch,
        ),
        "whitepaper_caption": ParagraphStyle(
            "WhitePaperCaption",
            parent=sheet["BodyText"],
            fontName="Times-Roman",
            fontSize=8.7,
            leading=10.2,
            alignment=TA_CENTER,
            spaceBefore=0.035 * inch,
            spaceAfter=0.075 * inch,
        ),
    }
    return styles


STYLES = base_styles()


class TocHeading(Paragraph):
    def __init__(self, text: str, style: ParagraphStyle, level: int = 0):
        super().__init__(text, style)
        self.toc_level = level
        self.heading_text = re.sub(r"<[^>]+>", "", text)


class AthoDocTemplate(BaseDocTemplate):
    def __init__(
        self,
        filename: str,
        header_text: str,
        document_title: str,
        keywords: str = KEYWORDS,
        publication_layout: bool = False,
        academic_layout: bool = False,
        revision_text: str = SPECIFICATION_REVISION,
        subject: str = SPECIFICATION_TAGLINE,
    ):
        super().__init__(
            filename,
            pagesize=LETTER,
            rightMargin=0.78 * inch,
            leftMargin=0.78 * inch,
            topMargin=0.82 * inch,
            bottomMargin=0.72 * inch,
        )
        frame = Frame(
            self.leftMargin,
            self.bottomMargin,
            self.width,
            self.height,
            id="normal",
        )
        self.header_text = header_text
        self.document_title = document_title
        self.keywords = keywords
        self.publication_layout = publication_layout
        self.academic_layout = academic_layout
        self.revision_text = revision_text
        self.subject = subject
        self._bookmark_counter = 0
        template = PageTemplate(id="main", frames=[frame], onPage=self._on_page)
        self.addPageTemplates([template])

    def beforeDocument(self):
        self._bookmark_counter = 0

    def _on_page(self, canvas, doc):
        canvas.saveState()
        canvas.setTitle(self.document_title)
        canvas.setAuthor(AUTHOR)
        canvas.setSubject(self.subject)
        canvas.setKeywords(self.keywords)
        canvas.setFont("Times-Roman", 9.4)
        canvas.setFillColor(HEADER_COLOR)
        page_number = canvas.getPageNumber()
        if self.academic_layout:
            canvas.setFillColor(colors.black)
            canvas.setFont("Times-Roman", 9)
            canvas.drawCentredString(LETTER[0] / 2, 0.38 * inch, str(page_number))
        elif self.publication_layout:
            if page_number > 1:
                header_y = LETTER[1] - 0.48 * inch
                canvas.drawString(doc.leftMargin, header_y, self.header_text)
                canvas.drawRightString(
                    LETTER[0] - doc.rightMargin,
                    header_y,
                    self.revision_text,
                )
                canvas.setStrokeColor(colors.HexColor("#b8b8b3"))
                canvas.setLineWidth(0.35)
                canvas.line(
                    doc.leftMargin,
                    LETTER[1] - 0.57 * inch,
                    LETTER[0] - doc.rightMargin,
                    LETTER[1] - 0.57 * inch,
                )
                canvas.drawCentredString(LETTER[0] / 2, 0.38 * inch, str(page_number))
        else:
            canvas.drawString(doc.leftMargin, LETTER[1] - 0.48 * inch, self.header_text)
            canvas.drawRightString(
                LETTER[0] - doc.rightMargin,
                LETTER[1] - 0.48 * inch,
                str(page_number),
            )
        canvas.restoreState()

    def afterFlowable(self, flowable):
        if hasattr(flowable, "toc_level"):
            self._bookmark_counter += 1
            key = f"bmk-{self._bookmark_counter}"
            self.canv.bookmarkPage(key)
            self.notify(
                "TOCEntry",
                (flowable.toc_level, flowable.heading_text, self.page, key),
            )


def specification_title_page():
    return [
        Spacer(1, 1.15 * inch),
        Paragraph("Atho", STYLES["title"]),
        Paragraph(
            "Protocol Design and Technical Specification",
            STYLES["subtitle"],
        ),
        Spacer(1, 0.06 * inch),
        Paragraph("TECHNICAL SPECIFICATION", STYLES["title_label"]),
        Paragraph(SPECIFICATION_TAGLINE, STYLES["title_meta"]),
        Paragraph(SPECIFICATION_REVISION, STYLES["title_meta"]),
        Spacer(1, 0.08 * inch),
        Table(
            [[Paragraph(RELEASE_NOTICE, STYLES["title_notice"])]],
            colWidths=[5.55 * inch],
            hAlign="CENTER",
            style=TableStyle(
                [
                    ("BOX", (0, 0), (-1, -1), 0.55, colors.HexColor("#777777")),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            ),
        ),
        Spacer(1, 0.16 * inch),
        Paragraph(AUTHOR, STYLES["title_meta"]),
        Paragraph(CONTACT, STYLES["title_meta"]),
        PageBreak(),
    ]


def load_document_body(source_path: Path) -> str:
    text = source_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    index = 0
    if index < len(lines) and lines[index].startswith("# "):
        index += 1
    if index < len(lines) and lines[index].startswith("## "):
        index += 1
    while index < len(lines):
        stripped = lines[index].strip()
        if not stripped or stripped.startswith("**"):
            index += 1
            continue
        break
    return "\n".join(lines[index:])


def split_h2_sections(markdown_text: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    current_title: str | None = None
    current_lines: list[str] = []
    for line in markdown_text.splitlines():
        if line.startswith("## "):
            if current_title is not None:
                sections.append((current_title, "\n".join(current_lines).strip()))
            current_title = line[3:].strip()
            current_lines = []
        else:
            current_lines.append(line)
    if current_title is not None:
        sections.append((current_title, "\n".join(current_lines).strip()))
    return sections


def markdown_to_html_fragment(markdown_text: str) -> str:
    return markdown.markdown(
        markdown_text,
        extensions=["extra", "tables", "fenced_code", "sane_lists"],
        output_format="html5",
    )


def html_markup(node) -> str:
    if isinstance(node, NavigableString):
        return html.escape(str(node))
    if not isinstance(node, Tag):
        return ""
    if node.name == "br":
        return "<br/>"
    if node.name in {"strong", "b"}:
        inner = "".join(html_markup(child) for child in node.children)
        return f"<b>{inner}</b>"
    if node.name in {"em", "i"}:
        inner = "".join(html_markup(child) for child in node.children)
        return f"<i>{inner}</i>"
    if node.name == "code":
        inner = html.escape(node.get_text())
        return f"<font name='Courier'>{inner}</font>"
    inner = "".join(html_markup(child) for child in node.children)
    return inner


def paragraph_from_tag(tag: Tag, style: ParagraphStyle):
    return Paragraph("".join(html_markup(child) for child in tag.children), style)


def list_flowable(tag: Tag, academic: bool = False):
    ordered = tag.name == "ol"
    items = []
    for li in tag.find_all("li", recursive=False):
        para = Paragraph(
            "".join(html_markup(child) for child in li.children),
            STYLES["whitepaper_bullet"] if academic else STYLES["bullet"],
        )
        items.append(ListItem(para))
    arguments = {
        "bulletType": "1" if ordered else "bullet",
        "leftIndent": 0.28 * inch if academic else 0.22 * inch,
    }
    if academic:
        arguments.update(
            bulletFontName="Times-Roman",
            bulletFontSize=9.5,
            bulletOffsetY=0,
        )
        if ordered:
            arguments["bulletFormat"] = "%s)"
    return ListFlowable(items, **arguments)


def table_flowable(rows: list[list[str]], academic: bool = False):
    cell_rows = []
    max_columns = max((len(row) for row in rows), default=1)
    table_width = 6.95 * inch
    col_widths = [table_width / max_columns for _ in range(max_columns)]
    table_body_style = ParagraphStyle(
        "TechnicalTableBody",
        parent=STYLES["body_no_indent"],
        fontSize=9.25,
        leading=11.2,
        alignment=TA_LEFT,
    )
    if academic:
        table_body_style = ParagraphStyle(
            "WhitePaperTableBody",
            parent=STYLES["whitepaper_body_no_indent"],
            fontSize=9,
            leading=10.6,
            alignment=TA_LEFT,
        )
    header_style = ParagraphStyle(
        "TableHeaderCell",
        parent=table_body_style,
        fontName="Times-Bold",
        fontSize=9.25,
        leading=11.2,
        textColor=colors.black,
    )
    for row_index, row in enumerate(rows):
        cell_rows.append(
            [
                Paragraph(
                    cell,
                    header_style if row_index == 0 else table_body_style,
                )
                if cell
                else Paragraph("", header_style if row_index == 0 else table_body_style)
                for cell in row
            ]
        )
    table = Table(cell_rows, repeatRows=1, hAlign="LEFT", colWidths=col_widths)
    table_commands = [
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.black),
        ("FONTNAME", (0, 0), (-1, 0), "Times-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9.25),
        ("LEADING", (0, 0), (-1, -1), 11.2),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, 0), 0.75, colors.black),
        ("LINEBELOW", (0, -1), (-1, -1), 0.75, colors.black),
    ]
    if academic:
        table_commands.insert(0, ("LINEABOVE", (0, 0), (-1, 0), 0.75, colors.black))
    else:
        table_commands.insert(
            0, ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8e9e6"))
        )
        table_commands.insert(
            1, ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, TABLE_ROW_ALT])
        )
        table_commands.insert(2, ("LINEABOVE", (0, 0), (-1, 0), 0.75, colors.black))
    table.setStyle(TableStyle(table_commands))
    return table


def add_arrow(drawing: Drawing, x1: float, y1: float, x2: float, y2: float):
    drawing.add(Line(x1, y1, x2, y2, strokeColor=ARROW_STROKE, strokeWidth=0.8))
    delta_x = x2 - x1
    delta_y = y2 - y1
    length = math.hypot(delta_x, delta_y)
    if length == 0:
        return
    unit_x = delta_x / length
    unit_y = delta_y / length
    base_x = x2 - 6 * unit_x
    base_y = y2 - 6 * unit_y
    perpendicular_x = -unit_y * 3.5
    perpendicular_y = unit_x * 3.5
    drawing.add(
        Line(
            x2,
            y2,
            base_x + perpendicular_x,
            base_y + perpendicular_y,
            strokeColor=ARROW_STROKE,
            strokeWidth=0.8,
        )
    )
    drawing.add(
        Line(
            x2,
            y2,
            base_x - perpendicular_x,
            base_y - perpendicular_y,
            strokeColor=ARROW_STROKE,
            strokeWidth=0.8,
        )
    )


def add_box(drawing: Drawing, x: float, y: float, w: float, h: float, text: str):
    drawing.add(
        Rect(
            x,
            y,
            w,
            h,
            rx=0,
            ry=0,
            fillColor=colors.white,
            strokeColor=BOX_STROKE,
            strokeWidth=0.75,
        )
    )
    lines = text.split("\n")
    base_y = y + h / 2 + ((len(lines) - 1) * 6)
    for index, line in enumerate(lines):
        drawing.add(
            String(
                x + w / 2,
                base_y - (index * 12),
                line,
                fontName="Times-Roman",
                fontSize=9.2,
                fillColor=colors.black,
                textAnchor="middle",
            )
        )


def fig_system_overview():
    d = Drawing(450, 184)
    top = [
        ("Wallet", 5),
        ("Transaction\nBuilder", 95),
        ("Profile-aware\nSigning", 185),
        ("Mempool\nAdmission", 275),
        ("Miner Block\nCandidate", 365),
    ]
    for label, x in top:
        add_box(d, x, 130, 80, 38, label)
    add_box(d, 180, 65, 100, 38, "Consensus\nValidation")
    add_box(d, 335, 65, 105, 38, "Block and UTXO\nStorage")
    add_box(d, 30, 10, 100, 38, "Wallet Sync")
    add_box(d, 180, 10, 100, 38, "Explorer\nand API")
    for (_, x1), (_, x2) in zip(top, top[1:]):
        add_arrow(d, x1 + 80, 149, x2, 149)
    add_arrow(d, 405, 130, 230, 103)
    add_arrow(d, 280, 84, 335, 84)
    add_arrow(d, 365, 65, 280, 39)
    add_arrow(d, 180, 29, 130, 29)
    return d


def fig_tx_signing():
    d = Drawing(450, 120)
    labels = [
        "Select\nUTXOs",
        "Canonical\nTx Body",
        "SHA3-384\nDigest",
        "Profile\nSign",
        "Broadcast",
        "Node\nRebuilds",
        "Verify /\nReject",
    ]
    x = 8
    for index, label in enumerate(labels):
        add_box(d, x, 42, 56, 34, label)
        if index < len(labels) - 1:
            add_arrow(d, x + 56, 59, x + 68, 59)
        x += 64
    return d


def fig_signature_choices():
    """Vector-only, symmetric overview of the two authorization routes."""
    d = Drawing(450, 304)
    add_box(d, 120, 268, 210, 32, "One mnemonic + exact seed passphrase")
    for x, title, derive, sign in [
        (5, "Lattice / Falcon-512", "NTRU lattice basis\nPublic key: 897 B; secret: 1,281 B", "Randomized short-vector signing\nCanonical signature: 666 B"),
        (240, "Hash / SLH-DSA-SHAKE-128s", "SHAKE seeds + public root\nPublic key: 32 B; secret: 64 B", "FORS + WOTS+ + Merkle hypertree\nCanonical signature: 7,856 B"),
    ]:
        center = x + 102.5
        add_box(d, x, 211, 205, 41, title + "\nSeparate receive / change branch")
        add_arrow(d, 225, 268, center, 252)
        add_box(d, x, 153, 205, 42, derive)
        add_arrow(d, center, 211, center, 195)
        add_box(d, x, 95, 205, 42, sign)
        add_arrow(d, center, 153, center, 137)
        add_arrow(d, center, 95, 225, 66)
    add_box(d, 45, 19, 360, 47, "Same UTXO ledger: owner, amounts, fee and work limits\nNetwork/genesis-bound digest; no cross-profile fallback\nInputs: one profile; outputs: either profile")
    return d


def fig_signature_costs():
    """Exact serializer sizes; separate scales avoid implying equal units."""
    d = Drawing(450, 218)
    for label, values, y in [
        ("Signature bytes", (666, 7856), 184),
        ("1-in / 2-out raw bytes", (1800, 8125), 117),
        ("Minimum fee (atoms)", (1800, 2176), 50),
    ]:
        d.add(String(5, y + 19, label, fontName="Times-Bold", fontSize=9))
        for index, (name, value) in enumerate(zip(("Lattice", "Hash"), values)):
            row = y - index * 20
            d.add(String(5, row, name, fontName="Times-Roman", fontSize=9))
            width = 275 * value / max(values)
            d.add(Rect(70, row - 3, width, 11, fillColor=colors.HexColor("#333333" if index == 0 else "#aaaaaa"), strokeColor=colors.black, strokeWidth=0.4))
            d.add(String(354, row, f"{value:,}", fontName="Times-Roman", fontSize=9))
    d.add(String(5, 2, "Independent scale per metric. Equal features do not imply equal cost or TPS.", fontName="Times-Italic", fontSize=8))
    return d


def fig_node_architecture():
    d = Drawing(450, 160)
    add_box(d, 18, 98, 92, 38, "P2P\nNetwork")
    add_box(d, 130, 98, 92, 38, "API / RPC")
    add_box(d, 242, 98, 92, 38, "Mempool")
    add_box(d, 354, 98, 78, 38, "Miner")
    add_box(d, 130, 28, 96, 40, "Consensus\nEngine")
    add_box(d, 250, 28, 88, 40, "Storage")
    add_box(d, 354, 28, 78, 40, "Wallet")
    add_arrow(d, 110, 117, 130, 117)
    add_arrow(d, 222, 117, 242, 117)
    add_arrow(d, 334, 117, 354, 117)
    add_arrow(d, 176, 98, 176, 68)
    add_arrow(d, 290, 98, 290, 68)
    add_arrow(d, 226, 48, 250, 48)
    add_arrow(d, 338, 48, 354, 48)
    add_arrow(d, 354, 117, 338, 48)
    return d


def fig_transaction_lifecycle():
    d = Drawing(450, 120)
    labels = [
        "Wallet\nCreation",
        "Local\nSigning",
        "Broadcast",
        "Mempool\nChecks",
        "Miner\nSelection",
        "Block\nInclusion",
        "UTXO\nUpdate",
        "Settlement",
    ]
    x = 6
    for index, label in enumerate(labels):
        add_box(d, x, 40, 48, 34, label)
        if index < len(labels) - 1:
            add_arrow(d, x + 48, 57, x + 56, 57)
        x += 54
    return d


def fig_adaptive_block_growth():
    d = Drawing(450, 226)
    line_color = colors.HexColor("#2d6a4f")
    guide_color = colors.HexColor("#d5d7d2")
    note_color = colors.HexColor("#4f554f")
    x0, y0 = 54, 52
    plot_w, plot_h = 350, 116

    d.add(
        String(
            225,
            210,
            "Sustained-demand scenario at the 35-second target cadence",
            fontName="Times-Italic",
            fontSize=10.8,
            textAnchor="middle",
        )
    )
    d.add(
        String(
            225,
            194,
            "Every completed 864-block epoch closes at or above 85% utilization",
            fontName="Times-Roman",
            fontSize=9.1,
            textAnchor="middle",
        )
    )

    d.add(Line(x0, y0, x0, y0 + plot_h, strokeColor=colors.black, strokeWidth=1.0))
    d.add(Line(x0, y0, x0 + plot_w, y0, strokeColor=colors.black, strokeWidth=1.0))

    for mb in [1.0, 1.5, 2.0, 2.5, 3.0]:
        y = y0 + ((mb - 1.0) / 2.0) * plot_h
        d.add(Line(x0, y, x0 + plot_w, y, strokeColor=guide_color, strokeWidth=0.55))
        d.add(String(x0 - 8, y - 3, f"{mb:g}", fontName="Times-Roman", fontSize=8, textAnchor="end"))

    points = [(0, 1.0), (1, 1.5), (2, 2.0), (3, 2.5), (4, 3.0)]
    coords = []
    for year, limit_mb in points:
        x = x0 + (year / 4.0) * plot_w
        y = y0 + ((limit_mb - 1.0) / 2.0) * plot_h
        coords.append((x, y, year, limit_mb))
        d.add(Line(x, y0, x, y0 - 3, strokeColor=colors.black, strokeWidth=0.8))
        d.add(String(x, y0 - 14, f"{year:g}", fontName="Times-Roman", fontSize=8, textAnchor="middle"))

    for (x1, y1, _, _), (x2, y2, _, _) in zip(coords, coords[1:]):
        d.add(Line(x1, y1, x2, y2, strokeColor=line_color, strokeWidth=2.4))
    for index, (x, y, _, limit_mb) in enumerate(coords):
        d.add(Circle(x, y, 2.8, fillColor=line_color, strokeColor=line_color))
        anchor = "start" if index == 0 else "end" if index == len(coords) - 1 else "middle"
        label_x = x + 5 if index == 0 else x - 5 if index == len(coords) - 1 else x
        d.add(
            String(
                label_x,
                y + 8,
                f"{limit_mb:.1f}M vB",
                fontName="Times-Bold",
                fontSize=8.1,
                fillColor=line_color,
                textAnchor=anchor,
            )
        )

    d.add(String(x0, y0 + plot_h + 12, "Active limit (million vbytes)", fontName="Times-Roman", fontSize=8.5, textAnchor="start"))
    d.add(String(225, 20, "Protocol years", fontName="Times-Roman", fontSize=8.7, textAnchor="middle"))
    d.add(
        String(
            225,
            5,
            "Usage drives each step: 35%-85% holds; at or below 35% follows the shrink schedule.",
            fontName="Times-Italic",
            fontSize=8.2,
            fillColor=note_color,
            textAnchor="middle",
        )
    )
    return d


def fig_block_validation():
    d = Drawing(450, 210)
    labels = [
        ("Raw Block\nBytes", 162),
        ("Header, Size,\nNetwork, Target", 126),
        ("Tx Decode and\nStructure Checks", 90),
        ("UTXO, Witness,\nProfile Verification", 54),
        ("Coinbase, Fees,\nMerkle Commitments", 18),
    ]
    for label, y in labels:
        add_box(d, 132, y, 186, 28, label)
    for (_, y1), (_, y2) in zip(labels, labels[1:]):
        add_arrow(d, 225, y1, 225, y2 + 28)
    add_box(d, 20, 18, 86, 28, "Reject")
    add_box(d, 344, 18, 86, 28, "Atomic Commit")
    add_arrow(d, 132, 32, 106, 32)
    add_arrow(d, 318, 32, 344, 32)
    return d


def fig_emission_model():
    d = Drawing(450, 236)
    supply_color = colors.HexColor("#2d6a4f")
    inflation_color = colors.HexColor("#8f3b2e")
    tail_color = colors.HexColor("#1d3557")
    guide_color = colors.HexColor("#c9ccc5")
    axis_color = colors.black
    horizon_years = 150.0
    tail_start_year = 7_000_001 / (31_536_000 / 35)

    left_x, right_x = 34, 238
    panel_y = 62
    panel_w = 174
    panel_h = 104

    d.add(
        String(
            225,
            220,
            "Atho permanent-tail target-cadence emission through year 150",
            fontName="Times-Italic",
            fontSize=11.2,
            textAnchor="middle",
        )
    )
    d.add(
        String(
            225,
            206,
            "8/4/2/1/0.5/0.25/0.125 eras, then 0.0625 ATHO forever",
            fontName="Times-Roman",
            fontSize=9.3,
            textAnchor="middle",
        )
    )

    def draw_panel(x0: float, title: str, y_label: str, y_ticks: list[tuple[float, str]], x_ticks):
        d.add(Rect(x0, panel_y, panel_w, panel_h, fillColor=colors.white, strokeColor=BOX_STROKE, strokeWidth=0.9))
        d.add(String(x0 + panel_w / 2, panel_y + panel_h + 12, title, fontName="Times-Bold", fontSize=9.4, textAnchor="middle"))
        d.add(Line(x0, panel_y, x0, panel_y + panel_h, strokeColor=axis_color, strokeWidth=1.1))
        d.add(Line(x0, panel_y, x0 + panel_w, panel_y, strokeColor=axis_color, strokeWidth=1.1))
        for value, label in y_ticks:
            y = panel_y + (value * panel_h)
            d.add(Line(x0 - 3, y, x0, y, strokeColor=axis_color, strokeWidth=0.8))
            d.add(Line(x0, y, x0 + panel_w, y, strokeColor=guide_color, strokeWidth=0.5))
            d.add(String(x0 - 7, y - 3, label, fontName="Times-Roman", fontSize=7.8, textAnchor="end"))
        for value, label in x_ticks:
            x = x0 + (value * panel_w)
            d.add(Line(x, panel_y, x, panel_y - 3, strokeColor=axis_color, strokeWidth=0.8))
            d.add(String(x, panel_y - 14, label, fontName="Times-Roman", fontSize=7.8, textAnchor="middle"))
        d.add(String(x0 + panel_w / 2, panel_y - 28, "Years", fontName="Times-Roman", fontSize=8.4, textAnchor="middle"))

    draw_panel(
        left_x,
        "Cumulative Subsidy (M ATHO)",
        "",
        [(0.0, "0"), (0.25, "6.25"), (0.50, "12.5"), (0.75, "18.75"), (1.0, "25")],
        [(0.0, "0"), (50 / horizon_years, "50"), (100 / horizon_years, "100"), (1.0, "150")],
    )
    draw_panel(
        right_x,
        "Next-Year Subsidy Inflation (%)",
        "",
        [(0.0, "0"), (0.25, "1.25"), (0.50, "2.5"), (0.75, "3.75"), (1.0, "5")],
        [(0.0, "0"), (50 / horizon_years, "50"), (100 / horizon_years, "100"), (1.0, "150")],
    )

    supply_points = [
        (0, 0.0),
        (5, 15.25205),
        (10, 16.0005125),
        (25, 16.84503125),
        (50, 18.2525625),
        (100, 21.067625),
        (150, 23.8826875),
    ]
    inflation_points = [
        (5, 2.953111),
        (10, 0.351872),
        (25, 0.334231),
        (50, 0.308457),
        (100, 0.267241),
        (150, 0.235741),
    ]

    def plot_series(x0: float, points: list[tuple[float, float]], max_y: float, color):
        coords = []
        for year, value in points:
            px = x0 + (year / horizon_years) * panel_w
            py = panel_y + (value / max_y) * panel_h
            coords.append((px, py))
        for (x1, y1), (x2, y2) in zip(coords, coords[1:]):
            d.add(Line(x1, y1, x2, y2, strokeColor=color, strokeWidth=2.1))
        for px, py in coords:
            d.add(Circle(px, py, 2.2, fillColor=color, strokeColor=color))
        return coords

    supply_coords = plot_series(left_x, supply_points, 25.0, supply_color)
    inflation_coords = plot_series(right_x, inflation_points, 5.0, inflation_color)

    supply_labels = [
        ("5Y 15.25M", supply_coords[1], 7, -5, "start"),
        ("25Y 16.85M", supply_coords[3], 7, 6, "start"),
        ("100Y 21.07M", supply_coords[5], 7, 6, "start"),
        ("150Y 23.88M", supply_coords[6], -4, -12, "end"),
    ]
    for label, (px, py), dx, dy, anchor in supply_labels:
        d.add(String(px + dx, py + dy, label, fontName="Times-Roman", fontSize=7.7, textAnchor=anchor))

    inflation_labels = [
        ("5Y 2.95%", inflation_coords[0], 5, -12, "start"),
        ("10Y 0.352%", inflation_coords[1], 7, 7, "start"),
        ("100Y 0.267%", inflation_coords[4], 7, 7, "start"),
        ("150Y 0.236%", inflation_coords[5], -4, 6, "end"),
    ]
    for label, (px, py), dx, dy, anchor in inflation_labels:
        d.add(String(px + dx, py + dy, label, fontName="Times-Roman", fontSize=7.7, textAnchor=anchor))

    tail_x = left_x + (tail_start_year / horizon_years) * panel_w
    d.add(Line(tail_x, panel_y, tail_x, panel_y + panel_h, strokeColor=tail_color, strokeWidth=1.1))
    d.add(String(tail_x + 3, panel_y + panel_h - 12, "Tail ~7.77Y", fontName="Times-Roman", fontSize=7.6))

    add_box(d, 36, 8, 112, 30, "Seven finite eras\n8 to 0.125 ATHO")
    add_box(d, 170, 8, 112, 30, "7.20656M ATHO /\nprotocol year")
    add_box(d, 304, 8, 112, 30, "0.0625 ATHO tail,\n56,301.25 / year")

    return d


def fig_transaction_costs():
    d = Drawing(450, 174)
    d.add(
        String(
            225,
            160,
            "Non-coinbase transaction admission",
            fontName="Times-Italic",
            fontSize=10.8,
            textAnchor="middle",
        )
    )

    add_box(
        d,
        14,
        82,
        184,
        62,
        "Required fee\nmax(600 atoms, raw bytes x 1)\n600 atoms is a floor, not a cap",
    )
    d.add(String(211, 109, "+", fontName="Times-Bold", fontSize=16, textAnchor="middle"))
    add_box(d, 226, 82, 116, 62, "Optional tip\nsender-selected\nabove the floor")
    d.add(String(354, 109, "=", fontName="Times-Bold", fontSize=16, textAnchor="middle"))
    add_box(d, 368, 82, 68, 62, "Total fee\npaid to\nminer")

    d.add(
        String(
            225,
            66,
            "Separate pass/fail admission gate",
            fontName="Times-Bold",
            fontSize=9.2,
            textAnchor="middle",
        )
    )
    add_box(
        d,
        76,
        10,
        298,
        44,
        "Anti-spam: byte fee floor + dust/shape/size limits\nOnly blocks contribute chainwork",
    )
    return d


def fig_mempool_admission():
    d = Drawing(450, 170)
    steps = [
        ("Incoming\nTransaction", 132),
        ("Decode /\nCanonicalize", 100),
        ("Version, Size,\nFee Floor", 68),
        ("Witness,\nUTXO, Profile", 36),
    ]
    for label, y in steps:
        add_box(d, 128, y, 194, 26, label)
    for (_, y1), (_, y2) in zip(steps, steps[1:]):
        add_arrow(d, 225, y1, 225, y2 + 26)
    add_box(d, 26, 36, 74, 26, "Reject")
    add_box(d, 350, 36, 76, 26, "Admit")
    add_arrow(d, 128, 49, 100, 49)
    add_arrow(d, 322, 49, 350, 49)
    add_box(d, 168, 4, 114, 22, "Conflict Tracking")
    add_arrow(d, 225, 36, 225, 26)
    return d


def fig_node_sync():
    d = Drawing(450, 150)
    lanes = [70, 200, 340]
    labels = ["Local Node", "Peer", "Chainstate"]
    for x, label in zip(lanes, labels):
        d.add(String(x, 132, label, fontName="Times-Bold", fontSize=10, textAnchor="middle"))
        d.add(Line(x, 26, x, 124, strokeColor=colors.black, strokeWidth=0.8))
    arrows = [
        (70, 118, 200, 118, "version"),
        (200, 104, 70, 104, "verack"),
        (70, 90, 200, 90, "getheaders"),
        (200, 76, 70, 76, "headers"),
        (70, 62, 200, 62, "getdata"),
        (200, 48, 70, 48, "block"),
        (70, 34, 340, 34, "validate and store"),
    ]
    for x1, y1, x2, y2, label in arrows:
        add_arrow(d, x1, y1, x2, y2)
        d.add(String((x1 + x2) / 2, y1 + 6, label, fontName="Times-Roman", fontSize=8, textAnchor="middle"))
    return d


def fig_wallet_node():
    d = Drawing(450, 150)
    add_box(d, 28, 76, 88, 36, "Mnemonic /\nSeed")
    add_box(d, 154, 76, 90, 36, "Wallet")
    add_box(d, 292, 76, 126, 36, "Local Node / RPC")
    add_box(d, 86, 18, 102, 34, "Addresses and\nBalance")
    add_box(d, 252, 18, 116, 34, "Broadcast,\nValidation, Status")
    add_arrow(d, 116, 94, 154, 94)
    add_arrow(d, 244, 94, 292, 94)
    add_arrow(d, 199, 76, 148, 52)
    add_arrow(d, 328, 76, 310, 52)
    add_arrow(d, 292, 94, 244, 94)
    return d


def fig_parallel_validation():
    d = Drawing(450, 165)
    add_box(d, 18, 104, 82, 34, "Decode")
    add_box(d, 120, 104, 96, 34, "Structural\nChecks")
    add_box(d, 236, 104, 96, 34, "Batch UTXO\nReads")
    add_box(d, 352, 104, 82, 34, "Join")
    add_box(d, 320, 20, 110, 36, "Atomic Apply\nand Commit")
    for x in [248, 286, 324]:
        add_box(d, x, 58, 52, 24, "Worker")
    add_arrow(d, 100, 121, 120, 121)
    add_arrow(d, 216, 121, 236, 121)
    add_arrow(d, 332, 121, 352, 121)
    add_arrow(d, 284, 104, 274, 82)
    add_arrow(d, 284, 104, 312, 82)
    add_arrow(d, 284, 104, 350, 82)
    add_arrow(d, 274, 58, 360, 104)
    add_arrow(d, 312, 58, 384, 104)
    add_arrow(d, 350, 58, 408, 104)
    add_arrow(d, 393, 104, 375, 56)
    return d


def fig_storage_commit():
    d = Drawing(450, 175)
    add_box(d, 18, 118, 104, 34, "Validated\nBlock")
    add_box(d, 146, 118, 120, 34, "Serialize Canonical\nBlock Bytes")
    add_box(d, 292, 118, 126, 34, "Append blkNNNN.dat\nor Rotate File")
    add_box(d, 80, 42, 120, 36, "Record File Number,\nOffset, Length")
    add_box(d, 238, 42, 160, 36, "LMDB Write Transaction:\nmetadata, txindex, UTXO")
    add_arrow(d, 122, 135, 146, 135)
    add_arrow(d, 266, 135, 292, 135)
    add_arrow(d, 355, 118, 318, 78)
    add_arrow(d, 298, 60, 200, 60)
    add_arrow(d, 200, 60, 200, 96)
    add_arrow(d, 146, 135, 140, 78)
    return d


def fig_privacy_layers():
    d = Drawing(450, 190)
    add_box(d, 18, 132, 100, 36, "Current Atho\nTransparent L1")
    add_box(d, 130, 132, 104, 36, "Wallet Privacy\nDefaults")
    add_box(d, 246, 132, 86, 36, "Silent\nReceive")
    add_box(d, 344, 132, 88, 36, "Coin\nControl")
    add_box(d, 72, 70, 112, 38, "Fixed-Denomination\nShield Notes")
    add_box(d, 206, 70, 116, 38, "Extension Block\nCommitment")
    add_box(d, 72, 12, 112, 38, "PQ Note\nEncryption")
    add_box(d, 206, 12, 116, 38, "STARK-Style\nBalance Proofs")
    add_arrow(d, 118, 150, 130, 150)
    add_arrow(d, 234, 150, 246, 150)
    add_arrow(d, 332, 150, 344, 150)
    add_arrow(d, 184, 132, 128, 108)
    add_arrow(d, 184, 132, 264, 108)
    add_arrow(d, 128, 70, 128, 50)
    add_arrow(d, 264, 70, 264, 50)
    return d


def fig_platinum_lite_receive():
    d = Drawing(450, 150)
    labels = [
        ("Receiver\nScan Key", 14),
        ("Reusable\nPrivacy Address", 100),
        ("Sender Derives\nUnique Output", 198),
        ("Encrypted\nNote Hint", 304),
        ("Normal Atho\nUTXO", 382),
    ]
    for label, x in labels:
        add_box(d, x, 78, 68, 36, label)
    for (_, x1), (_, x2) in zip(labels, labels[1:]):
        add_arrow(d, x1 + 68, 96, x2, 96)
    add_box(d, 168, 18, 112, 34, "Wallet Scans\nand Detects")
    add_box(d, 306, 18, 108, 34, "Amount Stays\nTransparent")
    add_arrow(d, 338, 78, 224, 52)
    add_arrow(d, 280, 35, 306, 35)
    return d


def fig_fixed_denoms():
    d = Drawing(450, 170)
    add_box(d, 18, 112, 92, 38, "Peg-In\nTransparent ATHO")
    add_box(d, 132, 112, 88, 38, "Split Into\nStandard Notes")
    add_box(d, 244, 112, 82, 38, "Merkle\nCommitments")
    add_box(d, 350, 112, 82, 38, "Nullifier\nSet")
    add_box(d, 74, 36, 94, 38, "Spend Notes\nPrivately")
    add_box(d, 204, 36, 104, 38, "Create New\nStandard Notes")
    add_box(d, 344, 36, 90, 38, "Peg-Out\nIf Needed")
    add_arrow(d, 110, 131, 132, 131)
    add_arrow(d, 220, 131, 244, 131)
    add_arrow(d, 326, 131, 350, 131)
    add_arrow(d, 174, 112, 121, 74)
    add_arrow(d, 168, 55, 204, 55)
    add_arrow(d, 308, 55, 344, 55)
    return d


def fig_extension_block():
    d = Drawing(450, 180)
    add_box(d, 28, 118, 96, 40, "Atho L1\nBlock")
    add_box(d, 174, 118, 102, 40, "Extension\nBlock Root")
    add_box(d, 326, 118, 96, 40, "Platinum\nShield Block")
    add_box(d, 18, 34, 106, 40, "Peg-In /\nPeg-Out Txs")
    add_box(d, 166, 34, 118, 40, "Shielded Notes,\nNullifiers, Proofs")
    add_box(d, 326, 34, 96, 40, "Full Node\nValidation")
    add_arrow(d, 124, 138, 174, 138)
    add_arrow(d, 276, 138, 326, 138)
    add_arrow(d, 76, 118, 71, 74)
    add_arrow(d, 377, 118, 377, 74)
    add_arrow(d, 124, 54, 166, 54)
    add_arrow(d, 284, 54, 326, 54)
    return d


def fig_pq_note_lifecycle():
    d = Drawing(450, 170)
    steps = [
        ("Create\nNote", 18),
        ("Encrypt\nMetadata", 106),
        ("Commit\nHash", 194),
        ("Publish\nCommitment", 282),
        ("Receiver\nScans", 370),
    ]
    for label, x in steps:
        add_box(d, x, 102, 62, 34, label)
    for (_, x1), (_, x2) in zip(steps, steps[1:]):
        add_arrow(d, x1 + 62, 119, x2, 119)
    add_box(d, 72, 32, 88, 34, "Typed Spend\nAuthorization")
    add_box(d, 188, 32, 86, 34, "Nullifier\nReveal")
    add_box(d, 302, 32, 94, 34, "Balance Proof\nVerification")
    add_arrow(d, 229, 102, 116, 66)
    add_arrow(d, 229, 102, 231, 66)
    add_arrow(d, 313, 102, 349, 66)
    return d


def fig_supply_nullifier():
    d = Drawing(450, 180)
    add_box(d, 24, 120, 108, 38, "Public Pool\nBalance")
    add_box(d, 168, 120, 114, 38, "Shielded Pool\nAccumulator")
    add_box(d, 318, 120, 108, 38, "Peg-Out\nRequest")
    add_box(d, 42, 42, 104, 38, "Nullifier Not\nPreviously Seen")
    add_box(d, 174, 42, 104, 38, "Proof Conserves\nValue")
    add_box(d, 306, 42, 104, 38, "Atomic State\nUpdate")
    add_arrow(d, 132, 139, 168, 139)
    add_arrow(d, 282, 139, 318, 139)
    add_arrow(d, 372, 120, 358, 80)
    add_arrow(d, 146, 61, 174, 61)
    add_arrow(d, 278, 61, 306, 61)
    add_arrow(d, 226, 120, 226, 80)
    return d


def fig_wallet_privacy_mode():
    d = Drawing(450, 170)
    add_box(d, 18, 112, 92, 38, "User Selects\nPrivacy Mode")
    add_box(d, 130, 112, 92, 38, "Wallet Builds\nCandidate")
    add_box(d, 242, 112, 92, 38, "Background\nPreparation")
    add_box(d, 354, 112, 78, 38, "Review\nScreen")
    add_box(d, 72, 38, 108, 38, "Transparent\nFallback")
    add_box(d, 220, 38, 118, 38, "Shielded Send\nWhen Ready")
    add_arrow(d, 110, 131, 130, 131)
    add_arrow(d, 222, 131, 242, 131)
    add_arrow(d, 334, 131, 354, 131)
    add_arrow(d, 176, 112, 126, 76)
    add_arrow(d, 288, 112, 279, 76)
    return d


def fig_activation_gates():
    d = Drawing(450, 180)
    rows = [
        ("Specification\nand Code", 18, 126),
        ("Regnet and\nTest Vectors", 126, 126),
        ("Public Testnet\nRehearsal", 234, 126),
        ("Validation\nReview", 342, 126),
        ("Signed\nRelease", 18, 48),
        ("Operator\nUpgrade Window", 126, 48),
        ("Fixed-Height\nActivation", 234, 48),
        ("Post-Activation\nMonitoring", 342, 48),
    ]
    for label, x, y in rows:
        add_box(d, x, y, 90, 36, label)
    add_arrow(d, 108, 144, 126, 144)
    add_arrow(d, 216, 144, 234, 144)
    add_arrow(d, 324, 144, 342, 144)
    add_arrow(d, 387, 126, 63, 84)
    add_arrow(d, 108, 66, 126, 66)
    add_arrow(d, 216, 66, 234, 66)
    add_arrow(d, 324, 66, 342, 66)
    return d


def add_academic_box(
    drawing: Drawing,
    x: float,
    y: float,
    width: float,
    height: float,
    title: str,
    lines: list[str],
):
    """Draw a restrained black-and-white box for the concise white paper."""
    drawing.add(
        Rect(
            x,
            y,
            width,
            height,
            fillColor=colors.white,
            strokeColor=colors.black,
            strokeWidth=0.75,
        )
    )
    drawing.add(
        String(
            x + width / 2,
            y + height - 13,
            title,
            fontName="Times-Bold",
            fontSize=8.5,
            textAnchor="middle",
        )
    )
    drawing.add(
        Line(
            x,
            y + height - 19,
            x + width,
            y + height - 19,
            strokeColor=colors.black,
            strokeWidth=0.45,
        )
    )
    text_y = y + height - 31
    for line in lines:
        drawing.add(
            String(
                x + 7,
                text_y,
                line,
                fontName="Times-Roman",
                fontSize=7.8,
            )
        )
        text_y -= 11


def add_academic_arrow(
    drawing: Drawing,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
):
    """Draw a thin open arrow that remains legible in print."""
    drawing.add(Line(x1, y1, x2, y2, strokeColor=colors.black, strokeWidth=0.8))
    delta_x = x2 - x1
    delta_y = y2 - y1
    length = math.hypot(delta_x, delta_y)
    if length == 0:
        return
    unit_x = delta_x / length
    unit_y = delta_y / length
    base_x = x2 - 6 * unit_x
    base_y = y2 - 6 * unit_y
    perpendicular_x = -unit_y * 3.5
    perpendicular_y = unit_x * 3.5
    drawing.add(
        Line(
            x2,
            y2,
            base_x + perpendicular_x,
            base_y + perpendicular_y,
            strokeColor=colors.black,
            strokeWidth=0.8,
        )
    )
    drawing.add(
        Line(
            x2,
            y2,
            base_x - perpendicular_x,
            base_y - perpendicular_y,
            strokeColor=colors.black,
            strokeWidth=0.8,
        )
    )


def fig_whitepaper_transaction_flow():
    d = Drawing(450, 130)
    box_width = 112
    box_height = 82
    box_y = 38
    positions = [6, 169, 332]
    contents = [
        ("Transaction n-1", "Input outpoint", "Output: lock + value", "Typed witness"),
        ("Transaction n", "Input outpoint", "Output: lock + value", "Typed witness"),
        ("Transaction n+1", "Input outpoint", "Output: lock + value", "Typed witness"),
    ]

    for x, (title, owner, value, proof) in zip(positions, contents):
        d.add(
            Rect(
                x,
                box_y,
                box_width,
                box_height,
                fillColor=colors.white,
                strokeColor=colors.black,
                strokeWidth=0.75,
            )
        )
        for offset in (62, 41, 20):
            d.add(
                Line(
                    x,
                    box_y + offset,
                    x + box_width,
                    box_y + offset,
                    strokeColor=colors.black,
                    strokeWidth=0.45,
                )
            )
        rows = [
            (title, "Times-Bold", 8.2, box_y + 69),
            (owner, "Times-Roman", 7.7, box_y + 48),
            (value, "Times-Roman", 7.7, box_y + 27),
            (proof, "Times-Roman", 7.7, box_y + 7),
        ]
        for label, font, size, y in rows:
            d.add(
                String(
                    x + box_width / 2,
                    y,
                    label,
                    fontName=font,
                    fontSize=size,
                    textAnchor="middle",
                )
            )

    for left_x, right_x in zip(positions, positions[1:]):
        ellipse_x = left_x + box_width + 25.5
        link_y = box_y + 51
        d.add(
            Ellipse(
                ellipse_x,
                link_y,
                19,
                10,
                fillColor=colors.white,
                strokeColor=colors.black,
                strokeWidth=0.7,
            )
        )
        d.add(
            String(
                ellipse_x,
                link_y - 2.5,
                "Hash",
                fontName="Times-Roman",
                fontSize=7.1,
                textAnchor="middle",
            )
        )
        add_academic_arrow(d, left_x + box_width, link_y, ellipse_x - 19, link_y)
        add_academic_arrow(d, ellipse_x + 19, link_y, right_x, link_y)

    for x in positions[1:]:
        center_x = x + box_width / 2
        d.add(
            Ellipse(
                center_x,
                13,
                33,
                10,
                fillColor=colors.white,
                strokeColor=colors.black,
                strokeWidth=0.7,
            )
        )
        d.add(
            String(
                center_x,
                10.5,
                "Profile Verify",
                fontName="Times-Roman",
                fontSize=7.1,
                textAnchor="middle",
            )
        )
        add_academic_arrow(d, center_x, box_y, center_x, 23)
    return d


def fig_whitepaper_chain():
    d = Drawing(450, 122)
    box_y = 20
    box_width = 174
    box_height = 88
    positions = [34, 242]

    for index, x in enumerate(positions):
        d.add(
            Rect(
                x,
                box_y,
                box_width,
                box_height,
                fillColor=colors.white,
                strokeColor=colors.black,
                strokeWidth=0.75,
            )
        )
        d.add(Line(x, 88, x + box_width, 88, strokeColor=colors.black, strokeWidth=0.45))
        d.add(Line(x, 59, x + box_width, 59, strokeColor=colors.black, strokeWidth=0.45))
        d.add(Line(x + 91, 59, x + 91, 88, strokeColor=colors.black, strokeWidth=0.45))
        d.add(Line(x + 87, 20, x + 87, 59, strokeColor=colors.black, strokeWidth=0.45))
        d.add(
            String(
                x + box_width / 2,
                95,
                f"Block n{'-1' if index == 0 else ''}",
                fontName="Times-Bold",
                fontSize=8.5,
                textAnchor="middle",
            )
        )
        d.add(String(x + 45.5, 73, "Previous Hash", fontName="Times-Roman", fontSize=7.6, textAnchor="middle"))
        d.add(String(x + 132.5, 73, "Target / Nonce", fontName="Times-Roman", fontSize=7.6, textAnchor="middle"))
        d.add(String(x + 43.5, 43, "Transaction Root", fontName="Times-Roman", fontSize=7.5, textAnchor="middle"))
        d.add(String(x + 130.5, 43, "Witness Root", fontName="Times-Roman", fontSize=7.5, textAnchor="middle"))
        d.add(String(x + box_width / 2, 28, "Tx    Tx    Tx    ...", fontName="Times-Roman", fontSize=7.7, textAnchor="middle"))

    hash_x = 225
    d.add(
        Ellipse(
            hash_x,
            97,
            16,
            9,
            fillColor=colors.white,
            strokeColor=colors.black,
            strokeWidth=0.7,
        )
    )
    d.add(String(hash_x, 94.5, "Hash", fontName="Times-Roman", fontSize=7, textAnchor="middle"))
    add_academic_arrow(d, positions[0] + box_width, 97, hash_x - 16, 97)
    add_academic_arrow(d, hash_x + 16, 97, positions[1], 73)
    return d


FIGURE_DRAWINGS = {
    "8.6. Equal Features and Measured Tradeoffs": fig_signature_choices,
    "29.5. Exact serialization and fees": fig_signature_costs,
    "4.3. Atho System Overview": fig_system_overview,
    "5.1. Atho Node Architecture": fig_node_architecture,
    "9.1. Transaction Signing and Verification Flow": fig_tx_signing,
    "9.2. Transaction Lifecycle": fig_transaction_lifecycle,
    "11.2. Adaptive Block-Limit Epoch Flow": fig_adaptive_block_growth,
    "13.8. Optional Tips and Transaction Anti-Spam Policy": fig_transaction_costs,
    "15.1. Block Validation Pipeline": fig_block_validation,
    "13.5. Cadence-Derived Issuance Through Year 150": fig_emission_model,
    "14.1. Mempool Admission Flow": fig_mempool_admission,
    "16.1. Node Sync and Block Propagation Flow": fig_node_sync,
    "18.1. Wallet-to-Node Interaction": fig_wallet_node,
    "27.3. Upgrade Lifecycle and Release Gates": fig_activation_gates,
    "15.2. Validation Pipeline and Parallel Work Distribution": fig_parallel_validation,
    "17.1. Hybrid Storage Commit Model": fig_storage_commit,
    "4.1. Layered Privacy Roadmap": fig_privacy_layers,
    "5.1. Platinum Shield Lite Receive Flow": fig_platinum_lite_receive,
    "6.1. Fixed-Denomination Shield Note Flow": fig_fixed_denoms,
    "7.1. Platinum Shield Extension Block Flow": fig_extension_block,
    "8.1. Post-Quantum Shielded Note Lifecycle": fig_pq_note_lifecycle,
    "10.1. Supply Safety and Nullifier Validation": fig_supply_nullifier,
    "12.1. Wallet Privacy Mode Flow": fig_wallet_privacy_mode,
    "14.1. Activation and Audit Gates": fig_activation_gates,
}


def figure_flowables(spec: FigureSpec):
    drawing = FIGURE_DRAWINGS[spec.heading]()
    caption = Paragraph(f"{spec.label} {spec.title}", STYLES["figure_caption"])
    return [drawing, caption, Spacer(1, 0.04 * inch)]


def figure_spec_for_heading(heading: str, figure_specs: Iterable[FigureSpec]):
    return next(item for item in figure_specs if item.heading == heading)


def clean_heading_display(title: str) -> str:
    if title == "Abstract":
        return "Abstract"
    return title


def render_html_section(
    markdown_text: str,
    heading_context: str,
    table_caption_map: dict[str, str | list[str]],
    skip_figure_pre_blocks: set[str],
    figure_specs: Iterable[FigureSpec] = WHITEPAPER_FIGURES,
    body_style: ParagraphStyle | None = None,
    academic: bool = False,
):
    html_fragment = markdown_to_html_fragment(markdown_text)
    soup = BeautifulSoup(html_fragment, "lxml")
    root = soup.body if soup.body else soup
    flowables = []
    current_subheading = ""
    inserted_context_figures: set[str] = set()
    table_caption_value = table_caption_map.get(heading_context)
    if isinstance(table_caption_value, list):
        table_captions = table_caption_value
    elif table_caption_value:
        table_captions = [table_caption_value]
    else:
        table_captions = []
    table_index = 0
    pre_index = 0
    paragraph_style = body_style or STYLES["body"]
    available_figure_headings = {spec.heading for spec in figure_specs}
    for node in root.children:
        if isinstance(node, NavigableString):
            if not str(node).strip():
                continue
            flowables.append(Paragraph(html.escape(str(node).strip()), paragraph_style))
            continue
        if not isinstance(node, Tag):
            continue
        if node.name == "h3":
            current_subheading = node.get_text(" ", strip=True)
            if current_subheading == "7.4. Post-Quantum Security Comparison":
                flowables.append(PageBreak())
            flowables.append(
                Paragraph(
                    current_subheading,
                    STYLES["whitepaper_subheading"] if academic else STYLES["subheading"],
                )
            )
            if academic and current_subheading in {"3.1. Two Peer Signature Constructions", "3.2. Equal Payment Workflows, Explicit Costs"}:
                first = current_subheading.startswith("3.1.")
                flowables.append(KeepTogether([
                    fig_signature_choices() if first else fig_signature_costs(),
                    Paragraph("<i>Figure 3.</i> One wallet, two peer authorization routes." if first else "<i>Figure 4.</i> Exact sizes and fee tradeoffs; not a security ranking.", STYLES["whitepaper_caption"]),
                ]))
            if (
                current_subheading in FIGURE_DRAWINGS
                and current_subheading in available_figure_headings
                and current_subheading not in inserted_context_figures
            ):
                spec = figure_spec_for_heading(current_subheading, figure_specs)
                flowables.extend(figure_flowables(spec))
                inserted_context_figures.add(current_subheading)
            continue
        if node.name == "h4":
            current_subheading = node.get_text(" ", strip=True)
            flowables.append(Paragraph(current_subheading, STYLES["subsubheading"]))
            continue
        if node.name == "p":
            text = node.get_text(" ", strip=True)
            if re.fullmatch(r"Table\s+\d+", text):
                continue
            if (
                current_subheading == ""
                and heading_context in FIGURE_DRAWINGS
                and heading_context in available_figure_headings
                and heading_context not in inserted_context_figures
            ):
                spec = figure_spec_for_heading(heading_context, figure_specs)
                flowables.extend(figure_flowables(spec))
                inserted_context_figures.add(heading_context)
            flowables.append(paragraph_from_tag(node, paragraph_style))
            continue
        if node.name in {"ul", "ol"}:
            if (
                current_subheading == ""
                and heading_context in FIGURE_DRAWINGS
                and heading_context in available_figure_headings
                and heading_context not in inserted_context_figures
            ):
                spec = figure_spec_for_heading(heading_context, figure_specs)
                flowables.extend(figure_flowables(spec))
                inserted_context_figures.add(heading_context)
            flowables.append(list_flowable(node, academic=academic))
            flowables.append(Spacer(1, 0.05 * inch))
            continue
        if node.name == "table":
            caption = table_captions[table_index] if table_index < len(table_captions) else None
            table_index += 1
            parts = []
            if caption and flowables and isinstance(flowables[-1], Paragraph):
                table_number = caption.partition(".")[0]
                if flowables[-1].getPlainText().startswith(table_number):
                    parts.append(flowables.pop())
            if caption:
                number, _, title = caption.partition(". ")
                parts.append(Paragraph(number, STYLES["caption_label"]))
                parts.append(Paragraph(title, STYLES["caption_title"]))
            rows = []
            for tr in node.find_all("tr"):
                row = []
                for cell in tr.find_all(["th", "td"]):
                    row.append("".join(html_markup(child) for child in cell.children))
                if row:
                    rows.append(row)
            parts.append(table_flowable(rows, academic=academic))
            if heading_context == "Appendix C. Code Reference Map" or len(rows) > 12:
                flowables.extend(parts)
            else:
                flowables.append(KeepTogether(parts))
            flowables.append(Spacer(1, 0.08 * inch))
            continue
        if node.name == "pre":
            if current_subheading in skip_figure_pre_blocks:
                continue
            text = node.get_text()
            if academic and heading_context == "3. Transactions" and pre_index == 0:
                flowables.append(
                    KeepTogether(
                        [
                            fig_whitepaper_transaction_flow(),
                            Paragraph(
                                "<i>Figure 1.</i> Transaction ownership and authorization flow.",
                                STYLES["whitepaper_caption"],
                            ),
                        ]
                    )
                )
                pre_index += 1
                continue
            if (
                academic
                and heading_context == "4. Timestamp Chain and Proof of Work"
                and pre_index == 0
            ):
                flowables.append(
                    KeepTogether(
                        [
                            fig_whitepaper_chain(),
                            Paragraph(
                                "<i>Figure 2.</i> Successive proof-of-work blocks commit to prior history.",
                                STYLES["whitepaper_caption"],
                            ),
                        ]
                    )
                )
                pre_index += 1
                continue
            if academic and heading_context == "9. Wallets and Address Safety":
                escaped_lines = [html.escape(line) for line in text.rstrip().splitlines()]
                flowables.append(
                    Paragraph("<br/>".join(escaped_lines), STYLES["whitepaper_equation"])
                )
                pre_index += 1
                continue
            flowables.append(
                Preformatted(
                    text.rstrip(),
                    STYLES["whitepaper_pre"] if academic else STYLES["pre"],
                )
            )
            pre_index += 1
            continue
        if node.name == "blockquote":
            flowables.append(
                paragraph_from_tag(
                    node,
                    STYLES["whitepaper_body_no_indent"]
                    if academic
                    else STYLES["body_no_indent"],
                )
            )
            continue
    return flowables


def build_technical_specification():
    markdown_body = load_document_body(SPECIFICATION_SOURCE)
    sections = split_h2_sections(markdown_body)
    section_map = {title: body for title, body in sections}

    doc = AthoDocTemplate(
        str(SPECIFICATION_PDF),
        "ATHO TECHNICAL SPECIFICATION",
        "Atho: Protocol Design and Technical Specification",
        KEYWORDS,
        publication_layout=True,
        revision_text=SPECIFICATION_REVISION,
        subject=SPECIFICATION_TAGLINE,
    )
    toc = TableOfContents()
    toc.levelStyles = [STYLES["toc_entry"]]

    story = specification_title_page()

    story.append(TocHeading("Abstract", STYLES["paper_heading"], 0))
    story.extend(
        render_html_section(
            section_map["Abstract"],
            "Abstract",
            {},
            set(),
        )
    )
    story.append(
        Paragraph(f"Keywords: {KEYWORDS}", STYLES["body_no_indent"])
    )
    story.append(PageBreak())

    story.append(Paragraph("Table of Contents", STYLES["toc_heading"]))
    story.append(toc)
    story.append(PageBreak())

    story.append(TocHeading("Executive Summary", STYLES["paper_heading"], 0))
    story.extend(
        render_html_section(
            section_map["Executive Summary"],
            "Executive Summary",
            {},
            set(),
        )
    )

    table_caption_map = {
        "4. System Overview": WHITEPAPER_TABLES[0],
        "6. Rust Implementation Strategy": [WHITEPAPER_TABLES[1], WHITEPAPER_TABLES[2]],
        "7. Cryptographic Design": WHITEPAPER_TABLES[3],
        "8. Native Rust Signature Implementations": WHITEPAPER_TABLES[4],
        "10. UTXO and Accounting Rules": WHITEPAPER_TABLES[5],
        "12. Proof-of-Work and Mining": WHITEPAPER_TABLES[6],
        "13. Monetary Policy and Emissions": [WHITEPAPER_TABLES[7], WHITEPAPER_TABLES[8]],
        "15. Consensus Validation": WHITEPAPER_TABLES[9],
        "21. Address and Encoding Design": WHITEPAPER_TABLES[10],
        "24. Security Model": WHITEPAPER_TABLES[11],
        "26. Testing, Auditing, and Benchmarking": [WHITEPAPER_TABLES[12], WHITEPAPER_TABLES[13]],
        "27. Governance and Network Upgrade Mechanism": [
            WHITEPAPER_TABLES[14],
            WHITEPAPER_TABLES[15],
        ],
        "Appendix B. Protocol Constants": WHITEPAPER_TABLES[16],
        "Appendix C. Code Reference Map": WHITEPAPER_TABLES[17],
        "Appendix H. Documentation Coverage and Authority": WHITEPAPER_TABLES[18],
    }
    skip_figure_pre: set[str] = set()

    for title, body in sections:
        if title in {"Executive Summary", "Abstract"}:
            continue
        heading = TocHeading(clean_heading_display(title), STYLES["paper_heading"], 0)
        section_flowables = render_html_section(
            body,
            title,
            table_caption_map,
            skip_figure_pre,
            body_style=(
                STYLES["appendix_legend"]
                if title == "Appendix G. Flowchart Source Text"
                else None
            ),
        )
        if title == "Appendix C. Code Reference Map":
            story.append(PageBreak())
            story.append(heading)
            story.extend(section_flowables)
        elif title == "Appendix B. Protocol Constants":
            story.append(KeepTogether([heading, *section_flowables]))
        else:
            story.append(heading)
            story.extend(section_flowables)

    doc.multiBuild(story)


def build_whitepaper():
    markdown_body = load_document_body(WHITEPAPER_SOURCE)
    sections = split_h2_sections(markdown_body)
    section_map = {title: body for title, body in sections}

    doc = AthoDocTemplate(
        str(WHITEPAPER_PDF),
        "ATHO WHITE PAPER",
        "Atho: A Post-Quantum-Aware Peer-to-Peer Electronic Cash System",
        KEYWORDS,
        publication_layout=False,
        academic_layout=True,
        revision_text=WHITEPAPER_REVISION,
        subject=WHITEPAPER_TAGLINE,
    )

    abstract_soup = BeautifulSoup(
        markdown_to_html_fragment(section_map["Abstract"]),
        "lxml",
    )
    abstract_paragraphs = abstract_soup.find_all("p")
    abstract_markup = " ".join(
        "".join(html_markup(child) for child in paragraph.children)
        for paragraph in abstract_paragraphs
    )

    story = [
        Spacer(1, 0.03 * inch),
        Paragraph(
            f"Atho: {WHITEPAPER_TAGLINE}",
            STYLES["whitepaper_title"],
        ),
        Paragraph(AUTHOR, STYLES["whitepaper_author"]),
        Paragraph(CONTACT, STYLES["whitepaper_author"]),
        Paragraph(WHITEPAPER_REVISION, STYLES["whitepaper_revision"]),
        Paragraph("Experimental software.", STYLES["whitepaper_revision"]),
        Spacer(1, 0.16 * inch),
        Paragraph(
            f"<b><i>Abstract.</i></b> {abstract_markup}",
            STYLES["whitepaper_abstract"],
        ),
    ]

    for title, body in sections:
        if title == "Abstract":
            continue
        heading = TocHeading(
            clean_heading_display(title),
            STYLES["whitepaper_heading"],
            0,
        )
        section_flowables = render_html_section(
            body,
            title,
            {},
            set(),
            (),
            body_style=STYLES["whitepaper_body"],
            academic=True,
        )
        if title == "References":
            story.append(KeepTogether([heading, *section_flowables]))
        else:
            story.append(heading)
            story.extend(section_flowables)

    doc.multiBuild(story)


def main():
    build_technical_specification()
    build_whitepaper()
    print(f"rendered {SPECIFICATION_PDF.relative_to(ROOT)}")
    print(f"rendered {WHITEPAPER_PDF.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
