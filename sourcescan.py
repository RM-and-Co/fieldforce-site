#!/usr/bin/env python3
"""Generate a safe, deterministic assessment of a source repository."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT = Path("exports/codebase-assessment.md")
EXCLUDE_DIRS = {
    ".git", ".next", ".turbo", ".cache", ".vercel", ".vinext", ".wrangler",
    "__pycache__", "node_modules", "out", "build", "dist", "coverage",
    "venv", ".venv", ".idea", ".vscode", "exports",
}
EXCLUDE_GLOBS = {
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp", "*.ico", "*.svg",
    "*.pdf", "*.zip", "*.rar", "*.7z", "*.gz", "*.tar", "*.bz2",
    "*.woff", "*.woff2", "*.ttf", "*.otf", "*.mp4", "*.mov", "*.avi",
    "*.mkv", "*.mp3", "*.wav", "*.ogg", "*.exe", "*.dll", "*.so",
    "*.dylib", "*.map", "*.pyc", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
}
SENSITIVE_GLOBS = {".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "credentials*", "service-account*.json", "*secret*"}
LANGUAGES = {
    ".ts": "TypeScript", ".tsx": "TypeScript/React", ".js": "JavaScript",
    ".jsx": "JavaScript/React", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".py": "Python", ".css": "CSS", ".scss": "SCSS", ".html": "HTML",
    ".md": "Markdown", ".json": "JSON", ".sql": "SQL", ".yml": "YAML",
    ".yaml": "YAML", ".toml": "TOML", ".sh": "Shell",
}
SOURCE_EXTENSIONS = set(LANGUAGES)
TEST_MARKERS = ("test", "tests", "spec", "__tests__", "e2e")
SECRET_PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "credential assignment": re.compile(r"(?i)\b(api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
}
TODO_PATTERN = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b", re.IGNORECASE)
DEBUG_PATTERNS = {
    "console logging": re.compile(r"\bconsole\.(?:log|debug)\s*\("),
    "Python debugger": re.compile(r"\b(?:breakpoint|pdb\.set_trace)\s*\("),
}


@dataclass(frozen=True)
class FileRecord:
    path: str
    size: int
    lines: int
    language: str
    is_test: bool


@dataclass(frozen=True)
class Finding:
    severity: str
    category: str
    path: str
    line: int | None
    message: str


def human_size(value: int) -> str:
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}TB"


def matches(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(name.lower(), pattern.lower()) for pattern in patterns)


def is_sensitive(path: Path) -> bool:
    return matches(path.name, SENSITIVE_GLOBS)


def is_test_path(path: Path) -> bool:
    parts = [part.lower() for part in path.parts]
    return any(marker in parts for marker in TEST_MARKERS) or bool(re.search(r"(?:^|[._-])(test|spec)(?:$|[._-])", path.stem.lower()))


def walk_files(root: Path, extra_excludes: set[str]) -> list[Path]:
    excluded = EXCLUDE_DIRS | extra_excludes
    result: list[Path] = []
    for current, dirs, files in os.walk(root):
        dirs[:] = sorted(name for name in dirs if name not in excluded and not name.startswith("."))
        for name in sorted(files):
            path = Path(current) / name
            if not matches(name, EXCLUDE_GLOBS) and not is_sensitive(path):
                result.append(path)
    return result


def read_text(path: Path, limit: int) -> tuple[str | None, bool]:
    try:
        raw = path.read_bytes()
    except OSError:
        return None, False
    if b"\0" in raw[:8192]:
        return None, False
    return raw[:limit].decode("utf-8", errors="replace"), len(raw) > limit


def project_signals(root: Path) -> list[str]:
    signals: list[str] = []
    package_path = root / "package.json"
    if package_path.exists():
        try:
            package = json.loads(package_path.read_text(encoding="utf-8"))
            dependencies = {**package.get("dependencies", {}), **package.get("devDependencies", {})}
            scripts = package.get("scripts", {})
            frameworks = [name for name in ("next", "react", "vite", "astro", "svelte") if name in dependencies]
            if frameworks:
                signals.append("Frameworks: " + ", ".join(frameworks))
            if scripts:
                signals.append("Package scripts: " + ", ".join(sorted(scripts)))
            signals.append(f"Declared packages: {len(dependencies)}")
        except (OSError, json.JSONDecodeError) as error:
            signals.append(f"package.json could not be parsed: {error}")
    for filename, label in (("tsconfig.json", "TypeScript configuration"), ("eslint.config.mjs", "ESLint configuration"), ("vercel.json", "Vercel deployment configuration"), ("Dockerfile", "Docker build"), ("supabase", "Supabase configuration")):
        if (root / filename).exists():
            signals.append(label)
    return signals


def assess(root: Path, paths: list[Path], read_limit: int, large_file_bytes: int):
    records: list[FileRecord] = []
    findings: list[Finding] = []
    unreadable = 0
    for path in paths:
        relative = path.relative_to(root)
        try:
            size = path.stat().st_size
        except OSError as error:
            unreadable += 1
            findings.append(Finding("warning", "readability", relative.as_posix(), None, str(error)))
            continue
        text, truncated = read_text(path, read_limit)
        if text is None:
            continue
        line_count = text.count("\n") + (1 if text else 0)
        if truncated:
            line_count = round(line_count * size / read_limit)
        record = FileRecord(relative.as_posix(), size, line_count, LANGUAGES.get(path.suffix.lower(), "Other"), is_test_path(relative))
        records.append(record)
        # Keep the scanner in repository metrics without reporting its own
        # heuristic patterns as findings about the product being assessed.
        if path.resolve() == Path(__file__).resolve():
            continue
        if size >= large_file_bytes and path.suffix.lower() in SOURCE_EXTENSIONS:
            findings.append(Finding("warning", "maintainability", record.path, None, f"Large source file ({human_size(size)}); consider splitting by responsibility."))
        for number, line in enumerate(text.splitlines(), start=1):
            if match := TODO_PATTERN.search(line):
                findings.append(Finding("info", "work marker", record.path, number, f"{match.group(1).upper()} marker"))
            if len(line) > 180:
                findings.append(Finding("info", "maintainability", record.path, number, "Line exceeds 180 characters"))
            for label, pattern in DEBUG_PATTERNS.items():
                if pattern.search(line):
                    findings.append(Finding("info", "debug code", record.path, number, label))
            for label, pattern in SECRET_PATTERNS.items():
                if pattern.search(line):
                    findings.append(Finding("critical", "security", record.path, number, f"Possible {label}; inspect and rotate if genuine (value omitted)."))
    return records, findings, unreadable


def render_tree(records: list[FileRecord]) -> str:
    tree: dict = {}
    for record in records:
        node = tree
        for part in Path(record.path).parts:
            node = node.setdefault(part, {})
    lines: list[str] = []
    def visit(node: dict, depth: int = 0) -> None:
        for name, children in sorted(node.items(), key=lambda item: (not bool(item[1]), item[0].lower())):
            lines.append(f"{'  ' * depth}- {name}{'/' if children else ''}")
            visit(children, depth + 1)
    visit(tree)
    return "\n".join(lines) or "- No text source files found"


def markdown_report(root: Path, records: list[FileRecord], findings: list[Finding], unreadable: int, include_tree: bool, include_content: bool, content_limit: int) -> str:
    total_bytes = sum(item.size for item in records)
    total_lines = sum(item.lines for item in records)
    language_files = Counter(item.language for item in records)
    language_lines = Counter()
    for item in records:
        language_lines[item.language] += item.lines
    tests = [item for item in records if item.is_test]
    source = [item for item in records if item.language not in {"Other", "Markdown", "JSON", "YAML", "TOML"}]
    critical = sum(item.severity == "critical" for item in findings)
    warnings = sum(item.severity == "warning" for item in findings)
    lines = [
        "# Codebase assessment", "", f"- **Repository:** `{root}`",
        f"- **Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"- **Text files assessed:** {len(records)} ({human_size(total_bytes)}, approximately {total_lines:,} lines)",
        f"- **Test files detected:** {len(tests)}",
        f"- **Findings:** {critical} critical, {warnings} warnings, {len(findings) - critical - warnings} informational",
        "", "## Executive assessment", "",
    ]
    if critical:
        lines.append("**Action required:** Possible credential material was detected. Review the security findings before sharing this report or deploying changes.")
    elif warnings:
        lines.append("No likely embedded credentials were detected in scanned text. The warnings identify maintainability concerns worth reviewing.")
    else:
        lines.append("No critical or warning-level signals were detected. This structural scan does not replace linting, tests, dependency audits, or runtime security testing.")
    if source and not tests:
        lines.append("\n**Testing gap:** Source files were found, but no conventionally named test files were detected.")
    lines.extend(["", "## Project signals", ""])
    lines.extend(f"- {signal}" for signal in (project_signals(root) or ["No recognised project configuration detected"]))
    if unreadable:
        lines.append(f"- Unreadable files: {unreadable}")
    lines.extend(["", "## Language and size profile", "", "| Language | Files | Approx. lines |", "|---|---:|---:|"])
    for language, count in sorted(language_files.items(), key=lambda item: (-language_lines[item[0]], item[0])):
        lines.append(f"| {language} | {count} | {language_lines[language]:,} |")
    lines.extend(["", "## Largest scanned files", "", "| File | Size | Approx. lines |", "|---|---:|---:|"])
    for item in sorted(records, key=lambda record: record.size, reverse=True)[:15]:
        lines.append(f"| `{item.path}` | {human_size(item.size)} | {item.lines:,} |")
    lines.extend(["", "## Findings", ""])
    if findings:
        order = {"critical": 0, "warning": 1, "info": 2}
        for item in sorted(findings, key=lambda finding: (order[finding.severity], finding.path, finding.line or 0)):
            location = f"`{item.path}:{item.line}`" if item.line else f"`{item.path}`"
            lines.append(f"- **{item.severity.upper()} · {item.category}:** {location} — {item.message}")
    else:
        lines.append("- No heuristic findings.")
    if include_tree:
        lines.extend(["", "## Repository tree", "", render_tree(records)])
    if include_content:
        lines.extend(["", "## Source excerpts", "", "> Binaries, generated files, lockfiles, and likely secret files are excluded.", ""])
        for item in records:
            path = root / item.path
            text, truncated = read_text(path, content_limit)
            if text is None:
                continue
            fence = path.suffix.lower().lstrip(".") or "text"
            lines.extend([f"### `{item.path}`", "", f"```{fence}", text.rstrip(), "```"])
            if truncated:
                lines.append(f"\n_Truncated at {human_size(content_limit)}._")
            lines.append("")
    lines.extend(["", "## Scope and limitations", "", "This report uses deterministic file and text heuristics. It does not execute application code, inspect excluded secret files, validate business logic, or replace the project’s build, lint, test, accessibility, dependency, and security checks.", ""])
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Assess a source repository and produce a shareable report.")
    parser.add_argument("path", nargs="?", type=Path, default=SCRIPT_DIR, help="Repository root (default: script directory)")
    parser.add_argument("--target", type=Path, default=Path("."), help="Subdirectory to assess, relative to repository root")
    parser.add_argument("-o", "--output", type=Path, help="Output path; use '-' for stdout")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--include-content", action="store_true", help="Append bounded source excerpts")
    parser.add_argument("--no-tree", action="store_true", help="Omit repository tree")
    parser.add_argument("--max-read-bytes", type=int, default=1_000_000, help="Maximum bytes analysed per file")
    parser.add_argument("--content-bytes", type=int, default=20_000, help="Maximum excerpt bytes per file")
    parser.add_argument("--large-file-bytes", type=int, default=150_000, help="Source size that triggers a warning")
    parser.add_argument("--exclude-dir", action="append", default=[], help="Additional directory name to exclude; repeatable")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    root = args.path.expanduser().resolve()
    target = (root / args.target).resolve() if not args.target.is_absolute() else args.target.resolve()
    if not root.is_dir() or not target.is_dir():
        print(f"Repository or target directory not found: {target}", file=sys.stderr)
        return 2
    try:
        target.relative_to(root)
    except ValueError:
        print("--target must be inside repository root", file=sys.stderr)
        return 2
    if min(args.max_read_bytes, args.content_bytes, args.large_file_bytes) < 1:
        print("Byte limits must be positive integers", file=sys.stderr)
        return 2
    records, findings, unreadable = assess(target, walk_files(target, set(args.exclude_dir)), args.max_read_bytes, args.large_file_bytes)
    if args.format == "json":
        report = json.dumps({"repository": str(root), "target": str(target), "summary": {"files": len(records), "bytes": sum(item.size for item in records), "lines": sum(item.lines for item in records), "unreadable": unreadable}, "files": [asdict(item) for item in records], "findings": [asdict(item) for item in findings], "project_signals": project_signals(root)}, indent=2) + "\n"
    else:
        report = markdown_report(target, records, findings, unreadable, not args.no_tree, args.include_content, args.content_bytes)
    if args.output == Path("-"):
        sys.stdout.write(report)
    else:
        output = args.output or (Path("exports/codebase-assessment.json") if args.format == "json" else DEFAULT_OUTPUT)
        output = output.expanduser() if output.is_absolute() else root / output.expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("w", encoding="utf-8", newline="\n") as output_file:
            output_file.write(report)
        print(f"Assessment complete: {output}")
        print(f"Scanned {len(records)} files; found {sum(item.severity == 'critical' for item in findings)} critical and {sum(item.severity == 'warning' for item in findings)} warning signals.")
    return 1 if any(item.severity == "critical" for item in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
