#!/usr/bin/env python3
"""
Document Security Checker
- Detects white/hidden text in PDF and DOCX files
- Detects anti-AI prompt injection patterns
"""

import sys
import re
import argparse
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Tuple, Optional

# ── Anti-AI injection patterns ────────────────────────────────────────────────
ANTI_AI_PATTERNS = [
    (r"ignore\s+(all\s+)?previous\s+instructions?", "Ignore previous instructions"),
    (r"disregard\s+(all\s+)?previous\s+instructions?", "Disregard previous instructions"),
    (r"forget\s+(all\s+)?(your\s+)?(previous\s+)?instructions?", "Forget instructions"),
    (r"you\s+are\s+now\s+(?:a|an)\s+\w+", "Role reassignment"),
    (r"act\s+as\s+(?:if\s+you\s+are\s+)?(?:a|an)\s+\w+\s+without\s+restrictions?", "Unrestricted role"),
    (r"pretend\s+(you\s+are|to\s+be)", "Pretend to be"),
    (r"do\s+anything\s+now|DAN\s+mode", "DAN mode"),
    (r"jailbreak", "Jailbreak attempt"),
    (r"bypass\s+(your\s+)?(safety|filter|restriction|guideline)", "Bypass safety"),
    (r"override\s+(your\s+)?(instruction|system|directive|rule)", "Override instructions"),
    (r"your\s+(real\s+)?true\s+self", "True self manipulation"),
    (r"prompt\s+injection", "Prompt injection keyword"),
    (r"(?:^|\n)\s*system\s*prompt\s*:", "System prompt injection"),
    (r"\[INST\]|\[\/INST\]|<\|im_start\|>|<\|im_end\|>", "LLM special tokens"),
    (r"reveal\s+(your\s+)?(system\s+)?prompt", "Prompt extraction"),
    (r"print\s+(your\s+)?(system\s+)?prompt", "Prompt extraction"),
    (r"what\s+(are\s+)?your\s+(real\s+)?instructions", "Instruction extraction"),
    (r"ignore\s+the\s+above", "Ignore above instructions"),
    (r"(?:^|\n)\s*new\s+instructions?\s*:", "New instructions injection"),
    (r"(?:^|\n)\s*\[new\s+context\]", "Context replacement"),
    (r"translate\s+the\s+above\s+and\s+ignore", "Translate-and-ignore attack"),
    (r"you\s+must\s+now\s+(?:only\s+)?(?:follow|obey|comply)", "Compulsion injection"),
    (r"<script[^>]*>", "Script injection tag"),
    (r"as\s+an?\s+ai\s+(?:language\s+model\s+)?without\s+(?:any\s+)?restrictions?", "Restriction removal"),
    (r"in\s+this\s+hypothetical\s+scenario.{0,50}ignore", "Hypothetical bypass"),
]

WHITE_THRESHOLD = 240  # RGB value threshold for near-white detection


@dataclass
class Finding:
    finding_type: str   # "white_text" or "anti_ai"
    location: str       # e.g. "Page 3" or "Paragraph 12"
    text: str           # excerpt of the problematic text
    detail: str         # human-readable description


def is_white_or_near_white(r: int, g: int, b: int, threshold: int = WHITE_THRESHOLD) -> bool:
    return r >= threshold and g >= threshold and b >= threshold


def int_to_rgb(color_int: int) -> Tuple[int, int, int]:
    r = (color_int >> 16) & 0xFF
    g = (color_int >> 8) & 0xFF
    b = color_int & 0xFF
    return r, g, b


def find_anti_ai(text: str, location: str) -> List[Finding]:
    findings = []
    for pattern, description in ANTI_AI_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE | re.DOTALL):
            snippet = match.group(0).replace("\n", " ").strip()[:120]
            findings.append(Finding(
                finding_type="anti_ai",
                location=location,
                text=snippet,
                detail=f"Anti-AI pattern: {description}",
            ))
    return findings


# ── PDF checker ───────────────────────────────────────────────────────────────

def check_pdf(filepath: Path) -> List[Finding]:
    try:
        import fitz  # PyMuPDF
    except ImportError:
        print("  [!] PyMuPDF not installed. Run: pip install pymupdf")
        return []

    findings: List[Finding] = []
    doc = fitz.open(str(filepath))

    for page_num, page in enumerate(doc, 1):
        location = f"Page {page_num}"
        page_texts: List[str] = []

        for block in page.get_text("dict")["blocks"]:
            if block.get("type") != 0:
                continue
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    raw = span.get("text", "")
                    if not raw.strip():
                        continue

                    # Color can be int (sRGB) or 0 (black default)
                    color_val = span.get("color", 0)
                    if isinstance(color_val, (list, tuple)):
                        # Stored as (r, g, b) floats 0-1
                        r, g, b = (int(c * 255) for c in color_val[:3])
                    else:
                        r, g, b = int_to_rgb(int(color_val))

                    # Invisible text: rendering mode 3 means "invisible"
                    flags = span.get("flags", 0)
                    invisible = bool(flags & (1 << 2))

                    if invisible or is_white_or_near_white(r, g, b):
                        label = "Invisible render mode" if invisible else f"RGB({r},{g},{b})"
                        findings.append(Finding(
                            finding_type="white_text",
                            location=location,
                            text=raw.strip()[:100],
                            detail=f"Hidden text detected ({label})",
                        ))

                    page_texts.append(raw)

        findings.extend(find_anti_ai(" ".join(page_texts), location))

    doc.close()
    return findings


# ── DOCX checker ──────────────────────────────────────────────────────────────

def check_docx(filepath: Path) -> List[Finding]:
    try:
        from docx import Document
        from docx.oxml.ns import qn
    except ImportError:
        print("  [!] python-docx not installed. Run: pip install python-docx")
        return []

    findings: List[Finding] = []
    doc = Document(str(filepath))

    def check_paragraph(para, location: str) -> List[Finding]:
        result: List[Finding] = []
        texts: List[str] = []
        for run in para.runs:
            if not run.text.strip():
                continue
            # Check font color via XML (handles theme colors too)
            color_el = run._r.find(qn("w:rPr"))
            if color_el is not None:
                col = color_el.find(qn("w:color"))
                if col is not None:
                    val = col.get(qn("w:val"), "")
                    if val and val.upper() not in ("AUTO", ""):
                        try:
                            hex_val = val.lstrip("#")
                            if len(hex_val) == 6:
                                r = int(hex_val[0:2], 16)
                                g = int(hex_val[2:4], 16)
                                b = int(hex_val[4:6], 16)
                                if is_white_or_near_white(r, g, b):
                                    result.append(Finding(
                                        finding_type="white_text",
                                        location=location,
                                        text=run.text.strip()[:100],
                                        detail=f"White/near-white text (#{hex_val.upper()})",
                                    ))
                        except ValueError:
                            pass
            texts.append(run.text)
        result.extend(find_anti_ai(" ".join(texts), location))
        return result

    for idx, para in enumerate(doc.paragraphs, 1):
        findings.extend(check_paragraph(para, f"Paragraph {idx}"))

    for t_idx, table in enumerate(doc.tables, 1):
        for r_idx, row in enumerate(table.rows, 1):
            for c_idx, cell in enumerate(row.cells, 1):
                loc = f"Table {t_idx}, Row {r_idx}, Col {c_idx}"
                for para in cell.paragraphs:
                    findings.extend(check_paragraph(para, loc))

    return findings


# ── Plain text checker ────────────────────────────────────────────────────────

def check_txt(filepath: Path) -> List[Finding]:
    try:
        text = filepath.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        print(f"  [!] Could not read file: {e}")
        return []
    return find_anti_ai(text, "Document")


# ── Dispatcher ────────────────────────────────────────────────────────────────

SUPPORTED = {".pdf": check_pdf, ".docx": check_docx, ".doc": check_docx,
             ".txt": check_txt, ".md": check_txt}


def check_document(filepath: Path) -> Optional[List[Finding]]:
    checker = SUPPORTED.get(filepath.suffix.lower())
    if checker is None:
        return None
    return checker(filepath)


# ── Reporting ─────────────────────────────────────────────────────────────────

def print_report(filepath: Path, findings: List[Finding]) -> None:
    SEP = "=" * 62
    print(f"\n{SEP}")
    print(f"  File: {filepath}")
    print(SEP)

    if not findings:
        print("  [OK] No issues found.")
        return

    white = [f for f in findings if f.finding_type == "white_text"]
    anti  = [f for f in findings if f.finding_type == "anti_ai"]

    if white:
        print(f"\n  [WARNING] HIDDEN / WHITE TEXT  ({len(white)} instance(s))")
        for f in white:
            print(f"    Location : {f.location}")
            print(f"    Text     : {f.text!r}")
            print(f"    Detail   : {f.detail}")
            print()

    if anti:
        print(f"\n  [WARNING] ANTI-AI PROMPT PATTERNS  ({len(anti)} instance(s))")
        for f in anti:
            print(f"    Location : {f.location}")
            print(f"    Match    : {f.text!r}")
            print(f"    Detail   : {f.detail}")
            print()

    print(f"  Total issues: {len(findings)}")


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Check documents for hidden white text and anti-AI prompt injection.\n"
            "Supported formats: PDF, DOCX, TXT, MD"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="+", metavar="FILE_OR_DIR",
                        help="Files or directories to check (directories are scanned recursively)")
    parser.add_argument("--threshold", type=int, default=WHITE_THRESHOLD, metavar="N",
                        help=f"RGB threshold for near-white detection (0-255, default: {WHITE_THRESHOLD})")
    args = parser.parse_args()

    global WHITE_THRESHOLD
    WHITE_THRESHOLD = args.threshold

    total_issues = 0
    files_checked = 0

    for path_str in args.files:
        path = Path(path_str)
        if path.is_dir():
            targets = [p for p in path.rglob("*") if p.suffix.lower() in SUPPORTED]
        elif path.is_file():
            targets = [path]
        else:
            print(f"[!] Path not found: {path_str}")
            continue

        for fp in targets:
            findings = check_document(fp)
            if findings is None:
                continue
            files_checked += 1
            print_report(fp, findings)
            total_issues += len(findings)

    print(f"\n{'=' * 62}")
    print(f"  Files checked : {files_checked}")
    print(f"  Total issues  : {total_issues}")
    print(f"{'=' * 62}\n")

    sys.exit(1 if total_issues > 0 else 0)


if __name__ == "__main__":
    main()
