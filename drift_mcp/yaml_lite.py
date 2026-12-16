"""Zero-dependency lightweight YAML-subset parser for Docker Compose and Kubernetes manifests."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class _Line:
    line_no: int
    indent: int
    text: str


def _strip_comment(raw: str) -> str:
    """Remove trailing YAML comments outside single or double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw[idx - 1].isspace():
                return raw[:idx].rstrip()
    return raw.rstrip()


def _split_key_value(text: str) -> tuple[str, str] | None:
    """Split 'key: value' or 'key:' respecting quoted keys."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip()
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = key[1:-1]
                val = text[idx + 1 :].strip()
                return key, val
    return None


def _split_inline_items(inner: str) -> list[str]:
    """Split comma-separated items inside inline [...] or {...}."""
    items: list[str] = []
    current: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            current.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                token = "".join(current).strip()
                if token:
                    items.append(token)
                current = []
                continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def parse_scalar(value: str) -> Any:
    """Parse a YAML scalar or inline list/dict into a Python value."""
    val = value.strip()
    if not val or val in ("~", "null", "Null", "NULL"):
        return None
    if val in ("true", "True", "TRUE", "yes", "Yes", "YES"):
        return True
    if val in ("false", "False", "FALSE", "no", "No", "NO"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [parse_scalar(item) for item in _split_inline_items(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for item in _split_inline_items(inner):
            kv = _split_key_value(item)
            if kv is not None:
                result[kv[0]] = parse_scalar(kv[1])
        return result
    try:
        if val.startswith(("0x", "0X")):
            return int(val, 16)
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _tokenize_lines(text: str) -> list[list[_Line]]:
    """Split multi-document YAML text into per-document non-empty logical lines."""
    docs: list[list[_Line]] = [[]]
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped_comment = _strip_comment(raw_line)
        if not stripped_comment.strip():
            continue
        stripped = stripped_comment.strip()
        if stripped == "---" or stripped.startswith("--- "):
            if docs[-1]:
                docs.append([])
            continue
        if stripped == "...":
            if docs[-1]:
                docs.append([])
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        docs[-1].append(_Line(line_no=idx, indent=indent, text=stripped))
    return [doc for doc in docs if doc]


def _parse_block(lines: list[_Line], start: int, min_indent: int) -> tuple[Any, int]:
    """Parse either a mapping or a sequence starting at index `start`."""
    if start >= len(lines):
        return None, start
    first = lines[start]
    if first.text == "-" or first.text.startswith("- "):
        return _parse_sequence(lines, start, first.indent)
    return _parse_mapping(lines, start, first.indent)


def _parse_sequence(lines: list[_Line], start: int, seq_indent: int) -> tuple[list[Any], int]:
    """Parse a YAML sequence at `seq_indent`."""
    items: list[Any] = []
    idx = start
    while idx < len(lines):
        line = lines[idx]
        if line.indent < seq_indent:
            break
        if line.indent > seq_indent:
            break
        if not (line.text == "-" or line.text.startswith("- ")):
            break

        rest = line.text[1:].strip() if len(line.text) > 1 else ""
        if not rest:
            idx += 1
            if idx < len(lines) and lines[idx].indent > seq_indent:
                child, idx = _parse_block(lines, idx, lines[idx].indent)
                items.append(child)
            else:
                items.append(None)
            continue

        kv = _split_key_value(rest)
        if kv is not None:
            key, raw_val = kv
            item_indent = line.indent + 2
            item_map: dict[str, Any] = {}
            idx += 1
            if raw_val in ("|", ">", "|-", ">-"):
                block_text, idx = _parse_multiline_scalar(lines, idx, item_indent)
                item_map[key] = block_text
            elif raw_val:
                item_map[key] = parse_scalar(raw_val)
            else:
                if idx < len(lines) and lines[idx].indent >= item_indent:
                    child, idx = _parse_block(lines, idx, lines[idx].indent)
                    item_map[key] = child
                else:
                    item_map[key] = None

            if idx < len(lines) and lines[idx].indent >= item_indent and not (
                lines[idx].text == "-" or lines[idx].text.startswith("- ")
            ):
                extra, idx = _parse_mapping(lines, idx, lines[idx].indent)
                if isinstance(extra, dict):
                    item_map.update(extra)
            items.append(item_map)
        else:
            items.append(parse_scalar(rest))
            idx += 1
    return items, idx


def _parse_multiline_scalar(lines: list[_Line], start: int, min_indent: int) -> tuple[str, int]:
    """Collect indented lines for a YAML block scalar (`|` or `>`)."""
    collected: list[str] = []
    idx = start
    while idx < len(lines) and lines[idx].indent >= min_indent:
        collected.append(lines[idx].text)
        idx += 1
    return "\n".join(collected), idx


def _parse_mapping(lines: list[_Line], start: int, map_indent: int) -> tuple[dict[str, Any], int]:
    """Parse a YAML mapping at `map_indent`."""
    mapping: dict[str, Any] = {}
    idx = start
    while idx < len(lines):
        line = lines[idx]
        if line.indent < map_indent:
            break
        if line.indent > map_indent:
            break
        if line.text == "-" or line.text.startswith("- "):
            break

        kv = _split_key_value(line.text)
        if kv is None:
            idx += 1
            continue
        key, raw_val = kv
        idx += 1

        if raw_val in ("|", ">", "|-", ">-"):
            block_text, idx = _parse_multiline_scalar(lines, idx, map_indent + 1)
            mapping[key] = block_text
        elif raw_val:
            mapping[key] = parse_scalar(raw_val)
        else:
            if idx < len(lines) and (
                lines[idx].indent > map_indent
                or (
                    lines[idx].indent == map_indent
                    and (lines[idx].text == "-" or lines[idx].text.startswith("- "))
                )
            ):
                child, idx = _parse_block(lines, idx, lines[idx].indent)
                mapping[key] = child
            else:
                mapping[key] = None
    return mapping, idx


def load_yaml_documents(text: str) -> list[Any]:
    """Parse YAML or JSON text into a list of parsed documents."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            return [parsed]
        except json.JSONDecodeError:
            pass

    docs_lines = _tokenize_lines(text)
    results: list[Any] = []
    for doc_lines in docs_lines:
        parsed, _ = _parse_block(doc_lines, 0, doc_lines[0].indent)
        if parsed is not None:
            results.append(parsed)
    return results
