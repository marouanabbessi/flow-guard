"""Doctor use case — fail-closed verification of the enforcement boundary.

``flow doctor --strict`` verifies the trusted config and the server-side controls the
process type assumes (ruleset, required checks, bypass actors, token permissions). Any
unreadable or missing control is an error: the doctor never reports "OK" when it cannot
verify something.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Any

from flow.domain.model.config import TrustedConfig

FORBIDDEN_TOKEN_PERMISSIONS = frozenset({
    "contents:write",
    "issues:write",
    "actions:write",
    "administration:write",
    "workflows:write",
    "checks:write",
    "statuses:write",
    "secrets:write",
    "environments:write",
    "deployments:write",
})
READ_ONLY_SCOPES = frozenset({
    "read:org",
    "read:packages",
    "read:user",
    "read:discussion",
    "read:project",
    "read:repo_hook",
    "read:gpg_key",
    "read:public_key",
    "read:ssh_signing_key",
})


@dataclass
class DoctorReport:
    checks: list[tuple[str, bool, str]]

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append((name, ok, detail))

    @property
    def errors(self) -> list[str]:
        return [f"{name}: {detail}" if detail else name for name, ok, detail in self.checks if not ok]

    @property
    def ok(self) -> bool:
        return not self.errors


def _strip_comment(line: str) -> str:
    return line.split("#", 1)[0].rstrip()


def _decode_double_quoted(text: str) -> str:
    out: list[str] = []
    i = 0
    simple = {
        "n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a",
        "b": "\b", "v": "\v", "f": "\f", "e": "\x1b", "\\": "\\",
        '"': '"', "/": "/", " ": " ", "N": "\u0085", "_": "\u00a0",
        "L": "\u2028", "P": "\u2029",
    }
    while i < len(text):
        char = text[i]
        if char != "\\" or i + 1 >= len(text):
            out.append(char)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt in ("x", "u", "U"):
            width = {"x": 2, "u": 4, "U": 8}[nxt]
            digits = text[i + 2 : i + 2 + width]
            if len(digits) == width and all(c in "0123456789abcdefABCDEF" for c in digits):
                codepoint = int(digits, 16)
                if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                    raise _FlowSyntaxError("invalid Unicode escape")
                out.append(chr(codepoint))
                i += 2 + width
                continue
        out.append(nxt)
        i += 2
    return "".join(out)


def _unquote(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] == '"':
        return _decode_double_quoted(text[1:-1])
    if len(text) >= 2 and text[0] == text[-1] and text[0] == "'":
        return text[1:-1].replace("''", "'")
    return text


def _strip_inline_comment(value: str) -> str:
    out: list[str] = []
    quote: str | None = None
    i = 0
    n = len(value)
    while i < n:
        char = value[i]
        if quote:
            out.append(char)
            if quote == '"' and char == "\\" and i + 1 < n:
                out.append(value[i + 1])
                i += 2
                continue
            if quote == "'" and char == "'" and i + 1 < n and value[i + 1] == "'":
                out.append(value[i + 1])
                i += 2
                continue
            if char == quote:
                quote = None
            i += 1
            continue
        if char in ("'", '"'):
            prev = value[i - 1] if i > 0 else ""
            if not prev or prev in "[{,: ":
                quote = char
            out.append(char)
            i += 1
            continue
        if char == "#" and (i == 0 or value[i - 1].isspace()):
            break
        out.append(char)
        i += 1
    return "".join(out).strip()


def _clean_value(value: str) -> str:
    return _unquote(_strip_inline_comment(value))


class _FlowSyntaxError(Exception):
    pass


_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-]?[1-9]|[1-9][+-]?|[+-])?$")


def _is_block_scalar(value: str) -> bool:
    return bool(_BLOCK_SCALAR_RE.fullmatch(value.strip()))


def _is_merge_key(raw_key: str) -> bool:
    text = raw_key.strip()
    lowered = text.lower()
    if "!!merge" in lowered or "yaml.org,2002:merge" in lowered:
        return True
    cleaned, _anchor = _strip_anchor(text)
    return _clean_value(cleaned) == "<<"


def _strip_yaml_tags(text: str) -> str:
    value = text.strip()
    while True:
        if value.startswith("!!"):
            parts = value.split(None, 1)
            value = parts[1].strip() if len(parts) > 1 else ""
        elif value.startswith("!<"):
            end = value.find(">")
            if end == -1:
                raise _FlowSyntaxError("unterminated YAML tag")
            value = value[end + 1 :].strip()
        elif value.startswith("!") and not value.startswith("!="):
            parts = value.split(None, 1)
            value = parts[1].strip() if len(parts) > 1 else ""
        else:
            break
    return value


def _strip_anchor(value: str) -> tuple[str, str | None]:
    text = value.strip()
    anchor: str | None = None
    changed = True
    while changed:
        changed = False
        text = text.strip()
        if text.startswith("&"):
            parts = text.split(None, 1)
            anchor = parts[0][1:] or anchor
            text = parts[1].strip() if len(parts) > 1 else ""
            changed = True
        elif text.startswith("!!") or text.startswith("!<") or (
            text.startswith("!") and not text.startswith("!=")
        ):
            text = _strip_yaml_tags(text)
            changed = True
    return text, anchor


def _flow_scalar_start(text: str, index: int) -> bool:
    j = index - 1
    while j >= 0 and text[j] in " \t":
        j -= 1
    if j < 0:
        return True
    return text[j] in "[{,:"


def _split_flow(text: str, sep: str = ",") -> list[str]:
    items: list[str] = []
    current: list[str] = []
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        char = text[i]
        if char in "[{":
            depth += 1
            current.append(char)
            i += 1
            continue
        if char in "]}":
            depth -= 1
            if depth < 0:
                raise _FlowSyntaxError("unbalanced flow collection")
            current.append(char)
            i += 1
            continue
        if char in ("'", '"') and _flow_scalar_start(text, i):
            quote = char
            current.append(char)
            i += 1
            closed = False
            while i < n:
                c = text[i]
                current.append(c)
                if quote == '"' and c == "\\" and i + 1 < n:
                    current.append(text[i + 1])
                    i += 2
                    continue
                if quote == "'" and c == "'" and i + 1 < n and text[i + 1] == "'":
                    current.append(text[i + 1])
                    i += 2
                    continue
                if c == quote:
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                raise _FlowSyntaxError("unclosed quoted scalar")
            continue
        if char == sep and depth == 0:
            items.append("".join(current).strip())
            current = []
            i += 1
            continue
        current.append(char)
        i += 1
    if depth != 0:
        raise _FlowSyntaxError("unclosed flow collection")
    if current:
        items.append("".join(current).strip())
    return [item for item in items if item]


def _split_flow_entry(item: str) -> tuple[str, str]:
    depth = 0
    i = 0
    n = len(item)
    while i < n:
        char = item[i]
        if char in "[{":
            depth += 1
            i += 1
            continue
        if char in "]}":
            depth -= 1
            i += 1
            continue
        if char in ("'", '"') and _flow_scalar_start(item, i):
            quote = char
            i += 1
            while i < n:
                c = item[i]
                if quote == '"' and c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if quote == "'" and c == "'" and i + 1 < n and item[i + 1] == "'":
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    break
                i += 1
            continue
        if char == ":" and depth == 0:
            return item[:i], item[i + 1 :]
        i += 1
    raise _FlowSyntaxError("flow mapping entry missing colon")


def _parse_flow(value: str, anchors: dict[str, Any] | None = None) -> Any:
    text = _strip_yaml_tags(value.strip())
    if text.startswith("&"):
        parts = text.split(None, 1)
        anchor_name = parts[0][1:]
        rest = parts[1].strip() if len(parts) > 1 else ""
        parsed_value = _parse_flow(rest, anchors) if rest else ""
        if anchors is not None and anchor_name:
            anchors[anchor_name] = parsed_value
        return parsed_value
    if text.startswith("*"):
        name = text[1:].strip()
        if anchors is not None:
            if name in anchors:
                return anchors[name]
            raise _FlowSyntaxError(f"unknown alias *{name}")
        return text
    if text.startswith("["):
        if not text.endswith("]"):
            raise _FlowSyntaxError("unclosed flow sequence")
        items = []
        for item in _split_flow(text[1:-1]):
            items.append(_parse_flow(item, anchors))
        return items
    if text.startswith("{"):
        if not text.endswith("}"):
            raise _FlowSyntaxError("unclosed flow mapping")
        mapping: dict[str, Any] = {}
        for item in _split_flow(text[1:-1]):
            key, val = _split_flow_entry(item)
            if _is_merge_key(key):
                raise _FlowSyntaxError("YAML merge keys are not supported")
            key_text = _strip_yaml_tags(key.strip())
            if key_text.startswith("*"):
                resolved_key = _parse_flow(key_text, anchors)
                key_name = str(resolved_key)
            elif key_text.startswith("&"):
                resolved_key = _parse_flow(key_text, anchors)
                key_name = str(resolved_key)
            else:
                key_name = _clean_value(key_text)
            if key_name.strip().strip("'\"") == "<<":
                raise _FlowSyntaxError("YAML merge keys are not supported")
            mapping[key_name] = _parse_flow(val, anchors)
        return mapping
    return _clean_value(text)


def _flow_mapping(value: str) -> dict[str, Any] | None:
    parsed = _parse_flow(value)
    return parsed if isinstance(parsed, dict) else None


def _flow_items(value: str) -> list[str]:
    parsed = _parse_flow(value)
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    if isinstance(parsed, dict):
        return [str(key) for key in parsed]
    return []


def _strip_shell_comment(line: str) -> str:
    out: list[str] = []
    quote: str | None = None
    for index, char in enumerate(line):
        if quote:
            out.append(char)
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
            out.append(char)
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            break
        else:
            out.append(char)
    return "".join(out).strip()


def _normalize_expr(value: Any) -> str:
    text = str(value or "")
    return re.sub(r"\[\s*['\"]([^'\"]+)['\"]\s*\]", r".\1", text)


def _resolve_flow_aliases(value: Any, anchors: dict[str, Any]) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("*"):
            return anchors.get(text[1:].strip(), value)
        return value
    if isinstance(value, list):
        return [_resolve_flow_aliases(item, anchors) for item in value]
    if isinstance(value, dict):
        return {k: _resolve_flow_aliases(v, anchors) for k, v in value.items()}
    return value


def _parse_workflow_inner(workflow: str) -> dict[str, Any]:
    """Indentation-aware parser for the workflow fields doctor checks."""
    raw_lines = workflow.lstrip("\ufeff").splitlines()
    parsed: dict[str, Any] = {
        "triggers": set(),
        "permissions": {},
        "jobs": {},
        "top_run": [],
        "env": {},
        "top_keys": set(),
        "syntax_error": False,
    }
    anchors: dict[str, Any] = {}

    def indent_of(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def next_content(start: int) -> int:
        i = start
        while i < len(raw_lines):
            raw = raw_lines[i]
            if raw.strip() and not raw.lstrip().startswith("#"):
                return i
            i += 1
        return i

    def collect_block(start: int, base_indent: int, header: str = "") -> tuple[str, int]:
        content: list[str] = []
        i = start
        content_indent: int | None = None
        match = re.search(r"[1-9]", header or "")
        if match:
            content_indent = base_indent + int(match.group(0))
        while i < len(raw_lines):
            raw = raw_lines[i]
            if not raw.strip():
                content.append("")
                i += 1
                continue
            indent = indent_of(raw)
            if content_indent is None:
                if indent <= base_indent:
                    break
                content_indent = indent
            if indent < content_indent:
                break
            content.append(raw[content_indent:].rstrip())
            i += 1
        return "\n".join(content), i

    def _quoted_closed(text: str, quote: str) -> bool:
        if quote == '"':
            escaped = False
            for ch in text[1:]:
                if escaped:
                    escaped = False
                    continue
                if ch == "\\":
                    escaped = True
                    continue
                if ch == '"':
                    return True
            return False
        i = 1
        while i < len(text):
            if text[i] == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                return True
            i += 1
        return False

    def parse_scalar_value(value: str, line_index: int, base_indent: int) -> tuple[str, int]:
        text = value.strip()
        if not text.startswith(("'", '"')):
            return _clean_value(text), line_index + 1
        quote = text[0]
        collected = [text]
        j = line_index + 1
        while not _quoted_closed("\n".join(collected), quote) and j < len(raw_lines):
            raw = raw_lines[j]
            if not raw.strip():
                collected.append("")
                j += 1
                continue
            if indent_of(raw) <= base_indent:
                break
            collected.append(raw.strip())
            j += 1
        combined = "\n".join(collected)
        if not _quoted_closed(combined, quote):
            parsed["syntax_error"] = True
            return _clean_value(text), j
        # Locate the closing quote.
        close_index = len(combined)
        i = 1
        while i < len(combined):
            ch = combined[i]
            if quote == '"':
                if ch == "\\" and i + 1 < len(combined):
                    i += 2
                    continue
                if ch == '"':
                    close_index = i
                    break
            else:
                if ch == "'":
                    if i + 1 < len(combined) and combined[i + 1] == "'":
                        i += 2
                        continue
                    close_index = i
                    break
            i += 1
        inner = combined[1:close_index]
        trailing = combined[close_index + 1 :].strip()
        if trailing:
            parsed["syntax_error"] = True
        lines = inner.split("\n")
        folded = ""
        i = 0
        while i < len(lines):
            line = lines[i]
            if quote == '"':
                backslashes = len(line) - len(line.rstrip("\\"))
                if backslashes % 2 == 1:
                    folded += line[:-1]
                    i += 1
                    empties = 0
                    while i < len(lines) and lines[i] == "":
                        empties += 1
                        i += 1
                    if empties:
                        folded += "\n" * empties
                    if i < len(lines):
                        folded += lines[i].lstrip()
                    i += 1
                    continue
            folded += line
            if i == len(lines) - 1:
                break
            j2 = i + 1
            empties = 0
            while j2 < len(lines) and lines[j2] == "":
                empties += 1
                j2 += 1
            if j2 >= len(lines):
                folded += "\n" * empties
                i = j2
                continue
            folded += " " if empties == 0 else "\n" * empties
            i = j2
        if quote == '"':
            return _decode_double_quoted(folded), j
        return folded.replace("''", "'"), j

    def resolve_alias(value: str, anchors_map: dict[str, Any]) -> Any:
        text = value.strip()
        if text.startswith("*"):
            name = text[1:].strip()
            if name in anchors_map:
                return anchors_map[name]
            parsed["syntax_error"] = True
            return text
        return text

    def is_merge_key(raw_key: str) -> bool:
        if _is_merge_key(raw_key):
            return True
        cleaned, _anchor = _strip_anchor(raw_key)
        if cleaned.startswith("*"):
            resolved = resolve_alias(cleaned, anchors)
            if isinstance(resolved, str) and resolved.strip().strip("'\"") == "<<":
                return True
        return False

    def parse_flow_value(value: str) -> Any:
        try:
            return _resolve_flow_aliases(_parse_flow(value, anchors), anchors)
        except _FlowSyntaxError:
            parsed["syntax_error"] = True
            return {}

    def trigger_names(value: Any) -> list[str]:
        if isinstance(value, list):
            names: list[str] = []
            for item in value:
                if isinstance(item, dict):
                    names.extend(str(k).strip() for k in item)
                else:
                    names.append(str(item).strip())
            return names
        if isinstance(value, dict):
            return [str(k).strip() for k in value]
        if value in (None, ""):
            return []
        return [str(value).strip()]

    def normalize_step(raw_step: Any) -> dict[str, Any] | None:
        if not isinstance(raw_step, dict):
            parsed["syntax_error"] = True
            return None
        step: dict[str, Any] = {
            "uses": raw_step.get("uses"),
            "run": raw_step.get("run"),
            "with": raw_step.get("with") if isinstance(raw_step.get("with"), dict) else (
                {"__inline__": str(raw_step.get("with"))} if raw_step.get("with") is not None else {}
            ),
            "env": raw_step.get("env") if isinstance(raw_step.get("env"), dict) else (
                {"__inline__": str(raw_step.get("env"))} if raw_step.get("env") is not None else {}
            ),
            "continue-on-error": raw_step.get("continue-on-error"),
            "if": raw_step.get("if"),
        }
        for extra_key, extra_val in raw_step.items():
            if extra_key not in step:
                step[extra_key] = extra_val
        return step

    def build_flow_job(flow_job: Any) -> dict[str, Any] | None:
        if not isinstance(flow_job, dict):
            parsed["syntax_error"] = True
            return None
        flow_perms = flow_job.get("permissions")
        if isinstance(flow_perms, str):
            flow_perms = {"__inline__": flow_perms}
        job = {
            "name": flow_job.get("name"),
            "steps": [],
            "permissions": flow_perms,
            "env": flow_job.get("env") if isinstance(flow_job.get("env"), dict) else {},
            "if": flow_job.get("if"),
            "continue-on-error": flow_job.get("continue-on-error"),
        }
        for extra_key, extra_val in flow_job.items():
            if extra_key not in job:
                job.setdefault("__extra_keys__", []).append(extra_key)
        raw_steps = flow_job.get("steps") or []
        if isinstance(raw_steps, list):
            for raw_step in raw_steps:
                step = normalize_step(raw_step)
                if step is not None:
                    job["steps"].append(step)
        elif raw_steps:
            parsed["syntax_error"] = True
        return job

    def parse_mapping(start: int, base_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        i = next_content(start)
        direct_indent: int | None = None
        while i < len(raw_lines):
            raw = raw_lines[i]
            if not raw.strip() or raw.lstrip().startswith("#"):
                i += 1
                continue
            indent = indent_of(raw)
            if indent <= base_indent:
                break
            if direct_indent is None:
                direct_indent = indent
            if indent < direct_indent:
                break
            if indent > direct_indent:
                parsed["syntax_error"] = True
                i += 1
                continue
            text = raw.strip()
            if ":" not in text:
                parsed["syntax_error"] = True
                i += 1
                continue
            key, value = text.split(":", 1)
            if is_merge_key(key):
                parsed["syntax_error"] = True
                i += 1
                continue
            key_cleaned, _key_anchor = _strip_anchor(key)
            if key_cleaned.startswith("*"):
                key_value = resolve_alias(key_cleaned, anchors)
                key = str(key_value)
            else:
                key = _clean_value(key_cleaned)
            if key.strip().strip("'\"") == "<<":
                parsed["syntax_error"] = True
                i += 1
                continue
            value = _strip_inline_comment(value)
            cleaned, anchor = _strip_anchor(value)
            if cleaned.startswith("*"):
                mapping[key] = resolve_alias(cleaned, anchors)
                if anchor:
                    anchors[anchor] = mapping[key]
                i += 1
                continue
            if _is_block_scalar(cleaned):
                block, i = collect_block(i + 1, indent, cleaned)
                mapping[key] = block
                if anchor:
                    anchors[anchor] = block
                continue
            if cleaned.startswith(("'", '"')):
                parsed_value, i = parse_scalar_value(cleaned, i, indent)
                mapping[key] = parsed_value
                if anchor:
                    anchors[anchor] = parsed_value
                continue
            if cleaned == "":
                j = next_content(i + 1)
                if j < len(raw_lines) and indent_of(raw_lines[j]) > indent:
                    if raw_lines[j].strip().startswith("- "):
                        items, i = parse_list(j, indent)
                        mapping[key] = items
                    else:
                        nested, i = parse_mapping(j, indent)
                        mapping[key] = nested
                else:
                    mapping[key] = {}
                    i = j
                if anchor:
                    anchors[anchor] = mapping[key]
                continue
            if cleaned.startswith("{") or cleaned.startswith("["):
                parsed_value = parse_flow_value(cleaned)
            else:
                parsed_value = _clean_value(cleaned)
            mapping[key] = parsed_value
            if anchor:
                anchors[anchor] = parsed_value
            i += 1
        return mapping, i

    def parse_list(start: int, base_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        i = next_content(start)
        while i < len(raw_lines):
            raw = raw_lines[i]
            if not raw.strip() or raw.lstrip().startswith("#"):
                i += 1
                continue
            indent = indent_of(raw)
            if indent <= base_indent:
                break
            text = raw.strip()
            if not (text == "-" or text.startswith("- ")):
                parsed["syntax_error"] = True
                i += 1
                continue
            rest = text[1:].strip()
            if rest.startswith("#"):
                rest = ""
            raw_key_part = rest.split(":", 1)[0]
            if is_merge_key(raw_key_part):
                parsed["syntax_error"] = True
                i += 1
                continue
            rest, anchor_name = _strip_anchor(rest)
            if rest == "":
                j = next_content(i + 1)
                if j < len(raw_lines) and indent_of(raw_lines[j]) > indent:
                    if raw_lines[j].strip().startswith("- "):
                        item, i = parse_list(j, indent)
                    else:
                        item, i = parse_mapping(j, indent)
                else:
                    item = {}
                    i = j
                if anchor_name:
                    anchors[anchor_name] = item
                items.append(item)
                continue
            if rest.startswith("*"):
                item = resolve_alias(rest, anchors)
                if anchor_name:
                    anchors[anchor_name] = item
                items.append(item)
                i += 1
                continue
            if rest.startswith("{") or rest.startswith("["):
                item = parse_flow_value(rest)
                if anchor_name:
                    anchors[anchor_name] = item
                items.append(item)
                i += 1
                continue
            if ":" in rest and not rest.startswith(("'", '"')):
                # Inline mapping item; parse subsequent keys at deeper indent.
                key, value = rest.split(":", 1)
                item = {}
                if is_merge_key(key):
                    parsed["syntax_error"] = True
                    i += 1
                    continue
                key_cleaned, _key_anchor = _strip_anchor(key)
                if key_cleaned.startswith("*"):
                    key = str(resolve_alias(key_cleaned, anchors))
                else:
                    key = _clean_value(key_cleaned)
                if key.strip().strip("'\"") == "<<":
                    parsed["syntax_error"] = True
                    i += 1
                    continue
                value = _strip_inline_comment(value)
                cleaned, anchor = _strip_anchor(value)
                key_indent = indent + 1 + (len(text[1:]) - len(text[1:].lstrip()))
                if _is_block_scalar(cleaned):
                    block, i = collect_block(i + 1, key_indent, cleaned)
                    item[key] = block
                elif cleaned.startswith(("'", '"')):
                    item[key], i = parse_scalar_value(cleaned, i, key_indent)
                elif cleaned == "":
                    j = next_content(i + 1)
                    if j < len(raw_lines) and indent_of(raw_lines[j]) > indent:
                        if raw_lines[j].strip().startswith("- "):
                            nested_list, i = parse_list(j, indent)
                            item[key] = nested_list
                        else:
                            nested_map, i = parse_mapping(j, indent)
                            item[key] = nested_map
                    else:
                        item[key] = {}
                        i = j
                elif cleaned.startswith("*"):
                    item[key] = resolve_alias(cleaned, anchors)
                    i += 1
                else:
                    item[key] = (
                        parse_flow_value(cleaned)
                        if cleaned.startswith(("{", "["))
                        else _clean_value(cleaned)
                    )
                    i += 1
                if anchor:
                    anchors[anchor] = item[key]
                # Remaining keys of this item.
                j = next_content(i)
                if j < len(raw_lines) and indent_of(raw_lines[j]) > indent and not raw_lines[j].strip().startswith("- "):
                    extra, i = parse_mapping(j, indent)
                    item.update(extra)
                if anchor_name:
                    anchors[anchor_name] = item
                items.append(item)
                continue
            item = _clean_value(rest)
            if anchor_name:
                anchors[anchor_name] = item
            items.append(item)
            i += 1
        return items, i

    def parse_steps(start: int, steps_indent: int) -> tuple[list[dict[str, Any]], int]:
        raw_items, i = parse_list(start, steps_indent)
        steps: list[dict[str, Any]] = []
        for item in raw_items:
            step = normalize_step(item)
            if step is not None:
                steps.append(step)
        return steps, i

    i = 0
    while i < len(raw_lines):
        raw = raw_lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        indent = indent_of(raw)
        if indent != 0:
            parsed["syntax_error"] = True
            i += 1
            continue
        text = raw.strip()
        if ":" not in text:
            parsed["syntax_error"] = True
            i += 1
            continue
        key, value = text.split(":", 1)
        if is_merge_key(key):
            parsed["syntax_error"] = True
            i += 1
            continue
        key_cleaned, _key_anchor = _strip_anchor(key)
        if key_cleaned.startswith("*"):
            key = str(resolve_alias(key_cleaned, anchors))
        else:
            key = _clean_value(key_cleaned)
        if key.strip().strip("'\"") == "<<":
            parsed["syntax_error"] = True
            i += 1
            continue
        parsed["top_keys"].add(key)
        value = _strip_inline_comment(value)
        if key == "env":
            cleaned, anchor = _strip_anchor(value)
            if cleaned.startswith("*"):
                resolved = resolve_alias(cleaned, anchors)
                if isinstance(resolved, dict):
                    parsed["env"].update(resolved)
                elif resolved is not None:
                    parsed["syntax_error"] = True
                i += 1
                continue
            if cleaned.startswith("{"):
                parsed_value = parse_flow_value(cleaned)
                if isinstance(parsed_value, dict):
                    parsed["env"].update(parsed_value)
                if anchor:
                    anchors[anchor] = parsed_value
                i += 1
                continue
            if cleaned:
                parsed_value = _clean_value(cleaned)
                if anchor:
                    anchors[anchor] = parsed_value
                i += 1
                continue
            mapping, i = parse_mapping(i + 1, 0)
            parsed["env"].update(mapping)
            if anchor:
                anchors[anchor] = mapping
            continue
        if key == "on":
            cleaned, anchor = _strip_anchor(value)
            if cleaned.startswith("*"):
                resolved = resolve_alias(cleaned, anchors)
                parsed["triggers"].update(trigger_names(resolved))
                if anchor:
                    anchors[anchor] = resolved
                i += 1
                continue
            if _is_block_scalar(cleaned):
                block, i = collect_block(i + 1, 0, cleaned)
                for line in block.splitlines():
                    if line.strip():
                        parsed["triggers"].add(_clean_value(line.strip()))
                continue
            if cleaned.startswith(("'", '"')):
                parsed_value, i = parse_scalar_value(cleaned, i, 0)
                parsed["triggers"].update(trigger_names(parsed_value))
                if anchor:
                    anchors[anchor] = parsed_value
                continue
            if cleaned.startswith("{") or cleaned.startswith("["):
                parsed_value = parse_flow_value(cleaned)
                parsed["triggers"].update(trigger_names(parsed_value))
                if anchor:
                    anchors[anchor] = parsed_value
                i += 1
                continue
            if cleaned:
                parsed["triggers"].add(_clean_value(cleaned))
                if anchor:
                    anchors[anchor] = _clean_value(cleaned)
                i += 1
                continue
            # Block list or mapping (possibly anchored).
            j = next_content(i + 1)
            if j < len(raw_lines) and indent_of(raw_lines[j]) > 0:
                if raw_lines[j].strip().startswith("- "):
                    items, i = parse_list(j, 0)
                    parsed["triggers"].update(trigger_names(items))
                    if anchor:
                        anchors[anchor] = items
                else:
                    mapping, i = parse_mapping(j, 0)
                    parsed["triggers"].update(trigger_names(mapping))
                    if anchor:
                        anchors[anchor] = mapping
            else:
                i = j
            continue
        if key == "permissions":
            cleaned, anchor = _strip_anchor(value)
            if cleaned.startswith("*"):
                resolved = resolve_alias(cleaned, anchors)
                if isinstance(resolved, dict):
                    parsed["permissions"].update(resolved)
                else:
                    parsed["permissions"]["__inline__"] = str(resolved)
                i += 1
                continue
            if cleaned.startswith("{"):
                parsed_value = parse_flow_value(cleaned)
                if isinstance(parsed_value, dict):
                    parsed["permissions"].update(parsed_value)
                else:
                    parsed["permissions"]["__inline__"] = str(parsed_value)
                if anchor:
                    anchors[anchor] = parsed_value
                i += 1
                continue
            if cleaned:
                parsed["permissions"]["__inline__"] = _clean_value(cleaned)
                if anchor:
                    anchors[anchor] = _clean_value(cleaned)
                i += 1
                continue
            mapping, i = parse_mapping(i + 1, 0)
            parsed["permissions"].update(mapping)
            if anchor:
                anchors[anchor] = mapping
            continue
        if key == "jobs":
            jobs_cleaned, jobs_anchor = _strip_anchor(value)
            if jobs_cleaned.startswith("*"):
                resolved_jobs = resolve_alias(jobs_cleaned, anchors)
                if isinstance(resolved_jobs, dict):
                    for job_id, flow_job in resolved_jobs.items():
                        job = build_flow_job(flow_job)
                        if job is not None:
                            parsed["jobs"][str(job_id)] = job
                else:
                    parsed["syntax_error"] = True
                i += 1
                continue
            if jobs_cleaned.startswith("{"):
                flow_jobs = parse_flow_value(jobs_cleaned)
                if jobs_anchor:
                    anchors[jobs_anchor] = flow_jobs
                if isinstance(flow_jobs, dict):
                    for job_id, flow_job in flow_jobs.items():
                        job = build_flow_job(flow_job)
                        if job is not None:
                            parsed["jobs"][str(job_id)] = job
                i += 1
                continue
            j = next_content(i + 1)
            job_indent: int | None = None
            while j < len(raw_lines):
                sub = raw_lines[j]
                if not sub.strip() or sub.lstrip().startswith("#"):
                    j += 1
                    continue
                sub_indent = indent_of(sub)
                if sub_indent == 0:
                    break
                if job_indent is None:
                    job_indent = sub_indent
                if sub_indent != job_indent:
                    j += 1
                    continue
                sub_text = sub.strip()
                if ":" not in sub_text:
                    j += 1
                    continue
                job_id, job_value = sub_text.split(":", 1)
                if is_merge_key(job_id):
                    parsed["syntax_error"] = True
                    j += 1
                    continue
                job_id_cleaned, _job_id_anchor = _strip_anchor(job_id)
                if job_id_cleaned.startswith("*"):
                    job_id = str(resolve_alias(job_id_cleaned, anchors))
                else:
                    job_id = _clean_value(job_id_cleaned)
                if job_id.strip().strip("'\"") == "<<":
                    parsed["syntax_error"] = True
                    j += 1
                    continue
                job_value = _strip_inline_comment(job_value)
                cleaned, anchor = _strip_anchor(job_value)
                if cleaned.startswith("*"):
                    resolved = resolve_alias(cleaned, anchors)
                    if isinstance(resolved, dict):
                        job = build_flow_job(resolved)
                        if job is not None:
                            parsed["jobs"][job_id] = job
                    else:
                        parsed["syntax_error"] = True
                    j += 1
                    continue
                if cleaned.startswith("{"):
                    flow_job = parse_flow_value(cleaned)
                    job = build_flow_job(flow_job)
                    if job is not None:
                        parsed["jobs"][job_id] = job
                        if anchor:
                            anchors[anchor] = job
                    j += 1
                    continue
                job = {
                    "name": None, "steps": [], "permissions": None, "env": {},
                    "if": None, "continue-on-error": None,
                }
                j += 1
                prop_indent: int | None = None
                while j < len(raw_lines):
                    prop = raw_lines[j]
                    if not prop.strip() or prop.lstrip().startswith("#"):
                        j += 1
                        continue
                    pi = indent_of(prop)
                    if pi <= job_indent:
                        break
                    if prop_indent is None:
                        prop_indent = pi
                    if pi != prop_indent:
                        parsed["syntax_error"] = True
                        j += 1
                        continue
                    prop_text = prop.strip()
                    if ":" not in prop_text:
                        parsed["syntax_error"] = True
                        j += 1
                        continue
                    pkey, pvalue = prop_text.split(":", 1)
                    if is_merge_key(pkey):
                        parsed["syntax_error"] = True
                        j += 1
                        continue
                    pkey_cleaned, _pkey_anchor = _strip_anchor(pkey)
                    if pkey_cleaned.startswith("*"):
                        pkey = str(resolve_alias(pkey_cleaned, anchors))
                    else:
                        pkey = _clean_value(pkey_cleaned)
                    if pkey.strip().strip("'\"") == "<<":
                        parsed["syntax_error"] = True
                        j += 1
                        continue
                    pvalue = _strip_inline_comment(pvalue)
                    pcleaned, panchor = _strip_anchor(pvalue)
                    if pkey == "name":
                        if _is_block_scalar(pcleaned):
                            block, j = collect_block(j + 1, pi, pcleaned)
                            job["name"] = " ".join(
                                line.strip() for line in block.splitlines() if line.strip()
                            )
                        elif pcleaned.startswith(("'", '"')):
                            job["name"], j = parse_scalar_value(pcleaned, j, pi)
                        elif pcleaned.startswith("*"):
                            job["name"] = resolve_alias(pcleaned, anchors)
                            j += 1
                        else:
                            job["name"] = _clean_value(pcleaned)
                            j += 1
                        if panchor:
                            anchors[panchor] = job["name"]
                        continue
                    if pkey in ("if", "continue-on-error"):
                        if _is_block_scalar(pcleaned):
                            block, j = collect_block(j + 1, pi, pcleaned)
                            job[pkey] = block
                        elif pcleaned.startswith(("'", '"')):
                            job[pkey], j = parse_scalar_value(pcleaned, j, pi)
                        elif pcleaned.startswith("*"):
                            job[pkey] = resolve_alias(pcleaned, anchors)
                            j += 1
                        else:
                            job[pkey] = _clean_value(pcleaned)
                            j += 1
                        if panchor:
                            anchors[panchor] = job[pkey]
                        continue
                    if pkey == "permissions":
                        if pcleaned.startswith("*"):
                            resolved = resolve_alias(pcleaned, anchors)
                            job["permissions"] = resolved if isinstance(resolved, dict) else {"__inline__": str(resolved)}
                            if panchor:
                                anchors[panchor] = resolved
                            j += 1
                        elif pcleaned.startswith("{"):
                            parsed_perms = parse_flow_value(pcleaned)
                            job["permissions"] = parsed_perms if isinstance(parsed_perms, dict) else {"__inline__": str(parsed_perms)}
                            if panchor:
                                anchors[panchor] = parsed_perms
                            j += 1
                        elif pcleaned:
                            job["permissions"] = {"__inline__": _clean_value(pcleaned)}
                            if panchor:
                                anchors[panchor] = _clean_value(pcleaned)
                            j += 1
                        else:
                            mapping, j = parse_mapping(j + 1, pi)
                            job["permissions"] = mapping
                            if panchor:
                                anchors[panchor] = mapping
                        continue
                    if pkey == "env":
                        if pcleaned.startswith("*"):
                            resolved = resolve_alias(pcleaned, anchors)
                            job["env"] = resolved if isinstance(resolved, dict) else {}
                            if panchor:
                                anchors[panchor] = resolved
                            j += 1
                        elif pcleaned.startswith("{"):
                            parsed_env = parse_flow_value(pcleaned)
                            job["env"] = parsed_env if isinstance(parsed_env, dict) else {}
                            if panchor:
                                anchors[panchor] = parsed_env
                            j += 1
                        elif pcleaned:
                            if panchor:
                                anchors[panchor] = _clean_value(pcleaned)
                            j += 1
                        else:
                            mapping, j = parse_mapping(j + 1, pi)
                            job["env"] = mapping
                            if panchor:
                                anchors[panchor] = mapping
                        continue
                    if pkey == "steps":
                        if pcleaned.startswith("["):
                            raw_steps = parse_flow_value(pcleaned)
                            if isinstance(raw_steps, list):
                                job["steps"] = [
                                    step
                                    for step in (normalize_step(item) for item in raw_steps)
                                    if step is not None
                                ]
                            else:
                                parsed["syntax_error"] = True
                            j += 1
                        elif pcleaned.startswith("*"):
                            resolved_steps = resolve_alias(pcleaned, anchors)
                            if isinstance(resolved_steps, list):
                                job["steps"] = [
                                    step
                                    for step in (normalize_step(item) for item in resolved_steps)
                                    if step is not None
                                ]
                            else:
                                parsed["syntax_error"] = True
                            j += 1
                        elif pcleaned:
                            parsed["syntax_error"] = True
                            j += 1
                        else:
                            steps, j = parse_steps(j + 1, pi)
                            job["steps"] = steps
                        continue
                    job.setdefault("__extra_keys__", []).append(pkey)
                    if _is_block_scalar(pcleaned):
                        resolved, j = collect_block(j + 1, pi, pcleaned)
                    elif pcleaned.startswith(("'", '"')):
                        resolved, j = parse_scalar_value(pcleaned, j, pi)
                    elif pcleaned.startswith("*"):
                        resolved = resolve_alias(pcleaned, anchors)
                        j += 1
                    elif pcleaned.startswith(("{", "[")):
                        resolved = parse_flow_value(pcleaned)
                        j += 1
                    elif pcleaned == "":
                        jj = next_content(j + 1)
                        if jj < len(raw_lines) and indent_of(raw_lines[jj]) > pi:
                            if raw_lines[jj].strip().startswith("- "):
                                resolved, j = parse_list(jj, pi)
                            else:
                                resolved, j = parse_mapping(jj, pi)
                        else:
                            resolved = {}
                            j = jj
                    else:
                        resolved = _clean_value(pcleaned)
                        j += 1
                    if panchor:
                        anchors[panchor] = resolved
                parsed["jobs"][job_id] = job
                if anchor:
                    anchors[anchor] = job
            i = j
            continue
        if key == "run":
            cleaned_run, run_anchor = _strip_anchor(value)
            if cleaned_run.startswith("*"):
                parsed["top_run"].append(str(resolve_alias(cleaned_run, anchors)))
            else:
                parsed["top_run"].append(_clean_value(cleaned_run))
            if run_anchor:
                anchors[run_anchor] = parsed["top_run"][-1]
            i += 1
            continue
        cleaned, anchor = _strip_anchor(value)
        if cleaned.startswith("*"):
            parsed_value = resolve_alias(cleaned, anchors)
            i += 1
        elif cleaned.startswith(("{", "[")):
            parsed_value = parse_flow_value(cleaned)
            i += 1
        elif _is_block_scalar(cleaned):
            parsed_value, i = collect_block(i + 1, 0, cleaned)
        elif cleaned.startswith(("'", '"')):
            parsed_value, i = parse_scalar_value(cleaned, i, 0)
        elif cleaned == "":
            j = next_content(i + 1)
            if j < len(raw_lines) and indent_of(raw_lines[j]) > 0:
                if raw_lines[j].strip().startswith("- "):
                    parsed_value, i = parse_list(j, 0)
                else:
                    parsed_value, i = parse_mapping(j, 0)
            else:
                parsed_value = {}
                i = j
        else:
            parsed_value = _clean_value(cleaned)
            i += 1
        if anchor:
            anchors[anchor] = parsed_value
    return parsed


def _parse_workflow(workflow: str) -> dict[str, Any]:
    try:
        return _parse_workflow_inner(workflow)
    except (_FlowSyntaxError, ValueError, OverflowError):
        return {
            "triggers": set(),
            "permissions": {},
            "jobs": {},
            "top_run": [],
            "env": {},
            "top_keys": set(),
            "syntax_error": True,
        }


def _workflow_job_contexts(workflow: str) -> set[str]:
    parsed = _parse_workflow(workflow)
    contexts: set[str] = set()
    for job_id, job in parsed["jobs"].items():
        contexts.add(str(job.get("name") or job_id).strip())
    return contexts


def _permissions_ok(perms: dict[str, str], *, require_checks_write: bool) -> bool:
    if not isinstance(perms, dict) or not perms:
        return False
    for scope, level in perms.items():
        if scope == "__inline__":
            if level == "read-all" and not require_checks_write:
                continue
            return False
        if level not in ("read", "write"):
            return False
        if level == "write" and not (require_checks_write and scope == "checks"):
            return False
    if require_checks_write:
        return perms.get("checks") == "write" and perms.get("contents") == "read"
    return True


def _is_false_value(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return text in ("", "false", "${{ false }}", "${{false}}")


def _is_true_or_absent(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return text in ("", "true", "${{ true }}", "${{true}}")


def _workflow_checks(
    workflow: str, expected_default_branch: str = "main"
) -> list[tuple[str, bool, str]]:
    parsed = _parse_workflow(workflow)
    checks: list[tuple[str, bool, str]] = []
    allowed_top = {
        "name", "on", "permissions", "env", "jobs", "concurrency", "run-name",
    }
    unknown_top = sorted(set(parsed.get("top_keys", set())) - allowed_top)
    syntax_error = bool(parsed.get("syntax_error"))
    checks.append((
        "workflow.schema",
        not unknown_top and not syntax_error,
        "ok" if not unknown_top and not syntax_error
        else (
            f"unknown top-level workflow keys: {', '.join(unknown_top)}"
            if unknown_top else "unsupported YAML continuation/nesting in workflow"
        ),
    ))
    triggers = parsed["triggers"]
    trigger_ok = "pull_request_target" in triggers and "pull_request" not in triggers
    checks.append((
        "workflow.trigger",
        trigger_ok,
        "must use pull_request_target (and not pull_request)",
    ))
    job_steps = [
        (job_id, job, step)
        for job_id, job in parsed["jobs"].items()
        for step in job.get("steps", [])
    ]
    steps = [step for _, _, step in job_steps]
    allowed_step_keys = {
        "name", "uses", "with", "run", "env", "if", "continue-on-error",
        "id", "timeout-minutes", "working-directory",
    }
    allowed_job_keys = {
        "name", "runs-on", "steps", "permissions", "env", "if",
        "continue-on-error", "strategy", "needs", "timeout-minutes", "concurrency",
        "__extra_keys__",
    }
    shell_ok = True
    for job in parsed["jobs"].values():
        if any(key in ("shell", "defaults") for key in job.get("__extra_keys__", [])):
            shell_ok = False
    for step in steps:
        if any(key not in allowed_step_keys for key in step):
            shell_ok = False
    checks.append((
        "workflow.shell",
        shell_ok and "defaults" not in parsed.get("top_keys", set()),
        "custom shell/defaults are not allowed; use the default bash shell with errexit",
    ))
    verify_job_ids = set()
    for job_id, job in parsed["jobs"].items():
        if any(
            any(
                line.strip().startswith("flow verify-pr")
                for line in str(step.get("run") or "").splitlines()
            )
            for step in job.get("steps", [])
        ):
            verify_job_ids.add(job_id)
    verify_contexts = {
        str(parsed["jobs"][job_id].get("name") or job_id).strip()
        for job_id in verify_job_ids
    }
    decoy_contexts = {
        str(job.get("name") or job_id).strip()
        for job_id, job in parsed["jobs"].items()
        if job_id not in verify_job_ids
    }
    dynamic_job_names = any(
        "${{" in str(job.get("name") or "")
        for job in parsed["jobs"].values()
    )
    job_name_ok = (
        "flow-guard/verify" in verify_contexts
        and "flow-guard/verify" not in decoy_contexts
        and not dynamic_job_names
    )
    checks.append((
        "workflow.job_name",
        job_name_ok,
        "the job running verify-pr must be named flow-guard/verify (no decoy job)",
    ))
    allowed_uses_re = re.compile(
        r"^actions/(?:checkout|setup-python)@[0-9a-f]{40}$"
    )
    actions_ok = True
    for step in steps:
        uses = str(step.get("uses") or "")
        if uses and not allowed_uses_re.fullmatch(uses):
            actions_ok = False
    checks.append((
        "workflow.actions",
        actions_ok,
        "only actions/checkout and actions/setup-python are allowed in the verifier workflow",
    ))
    base_tokens = (
        "github.event.pull_request.head",
        "github.head_ref",
        "refs/pull",
        "merge_commit_sha",
        "pull/",
    )
    run_tokens = base_tokens + (
        "github.event.pull_request.number",
        "github.event.pull_request.url",
        "github.event.pull_request.html_url",
        "github.event.number",
        "gh pr checkout",
    )
    gh_pr_re = re.compile(r"\bgh\s+pr\b", re.IGNORECASE)

    bracket_re = re.compile(
        r"github\.event\.pull_request\s*\[\s*['\"]"
        r"(?:head|number|url|html_url|merge_commit_sha)['\"]\s*\]",
        re.IGNORECASE,
    )

    payload_re = re.compile(r"context\.payload\.pull_request", re.IGNORECASE)

    def forbidden_run(value: str) -> bool:
        text = _normalize_expr(str(value).replace("\\\n", " "))
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("flow verify-pr"):
                if any(token in stripped for token in base_tokens) or gh_pr_re.search(stripped):
                    return True
                continue
            if (
                any(token in stripped for token in run_tokens)
                or gh_pr_re.search(stripped)
                or bracket_re.search(stripped)
                or payload_re.search(stripped)
            ):
                return True
        return False

    def forbidden_env(value: str) -> bool:
        text = _normalize_expr(value)
        return (
            any(token in text for token in run_tokens)
            or bool(bracket_re.search(text))
            or bool(payload_re.search(text))
        )

    number_tokens = tuple(
        token for token in run_tokens if token not in base_tokens
    )

    def env_var_used_outside_verify(name: str, run_value: str) -> bool:
        escaped = re.escape(name)
        pattern = re.compile(
            r"\$\{\{\s*env\." + escaped + r"\b"
            r"|\$\{\{\s*env\[\s*['\"]" + escaped + r"['\"]\s*\]"
            r"|\$\{" + escaped + r"\}|\$" + escaped + r"\b"
            r"|\bprintenv\s+" + escaped + r"\b"
        )
        text = _normalize_expr(str(run_value).replace("\\\n", " "))
        for line in text.splitlines():
            if line.strip().startswith("flow verify-pr"):
                continue
            if pattern.search(line):
                return True
        return False

    def check_env_map(env_map: dict[str, Any], run_value: str) -> bool:
        if not isinstance(env_map, dict):
            return False
        tainted = False
        for name, raw in env_map.items():
            value = _normalize_expr(raw)
            if any(token in value for token in base_tokens) or bracket_re.search(value):
                return False
            if any(token in value for token in number_tokens):
                tainted = True
                if env_var_used_outside_verify(str(name), run_value):
                    return False
        if tainted:
            text = _normalize_expr(str(run_value).replace("\\\n", " "))
            for line in text.splitlines():
                if line.strip().startswith("flow verify-pr"):
                    continue
                if re.search(r"\bprintenv\b", line):
                    return False
        return True

    def expand_env_expr(value: str, env_map: dict[str, Any]) -> str:
        def repl(match: re.Match[str]) -> str:
            name = match.group(1) or match.group(2)
            return str(env_map.get(name, ""))
        return re.sub(
            r"\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"
            r"|\$\{\{\s*env\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]\s*\}\}",
            repl,
            value,
        )

    def step_dict(step: dict[str, Any], key: str) -> dict[str, Any]:
        value = step.get(key)
        return value if isinstance(value, dict) else {}

    no_pr_checkout = True
    for step in steps:
        run_value = str(step.get("run") or "").replace("\\\n", " ")
        if forbidden_run(run_value):
            no_pr_checkout = False
        step_env: dict[str, Any] = {}
        for source in (
            parsed.get("env") or {},
            parsed["jobs"].get(next((jid for jid, j in parsed["jobs"].items() if step in j.get("steps", [])), ""), {}).get("env") or {},
            step.get("env") or {},
        ):
            if isinstance(source, dict):
                step_env.update(source)
        for value in [str(v) for v in step_dict(step, "with").values()]:
            if forbidden_env(expand_env_expr(value, step_env)):
                no_pr_checkout = False
        if not check_env_map(step_dict(step, "env"), run_value):
            no_pr_checkout = False
        uses = str(step.get("uses") or "")
        if uses.startswith("actions/checkout@"):
            ref = str(step_dict(step, "with").get("ref", "")).strip()
            if ref != "${{ github.event.pull_request.base.sha }}":
                no_pr_checkout = False
    all_run = "\n".join(str(step.get("run") or "") for step in steps)
    for job in parsed["jobs"].values():
        if not check_env_map(job.get("env") if isinstance(job.get("env"), dict) else {}, all_run):
            no_pr_checkout = False
    if not check_env_map(parsed.get("env") or {}, all_run):
        no_pr_checkout = False
    for value in parsed.get("top_run", []):
        if forbidden_run(value):
            no_pr_checkout = False
    checks.append((
        "workflow.no_pr_checkout",
        no_pr_checkout,
        "must never check out or execute PR head code",
    ))
    base_checkout = any(
        str(step_dict(step, "with").get("ref", "")).strip()
        == "${{ github.event.pull_request.base.sha }}"
        and str(step.get("uses") or "").startswith("actions/checkout@")
        for step in steps
    )
    checks.append((
        "workflow.base_checkout",
        base_checkout,
        "must check out the trusted base commit (base.sha) with actions/checkout",
    ))
    install_re = re.compile(r"^(?:python(?:3)?\s+-m\s+)?pip3?\s+install\s+--no-deps\s+\.$")
    run_lines: list[str] = []
    allowed_run_ok = True
    for step in steps:
        if any(key not in allowed_step_keys for key in step):
            allowed_run_ok = False
        script = str(step.get("run") or "")
        if not script:
            continue
        joined = script.replace("\\\n", " ")
        lines = [
            _strip_shell_comment(line.strip())
            for line in joined.splitlines()
        ]
        lines = [line for line in lines if line]
        if len(lines) != 1:
            allowed_run_ok = False
            run_lines.extend(lines)
            continue
        line = lines[0]
        run_lines.append(line)
        normalized = re.sub(r"\s+", " ", line)
        if install_re.match(normalized):
            continue
        if line.startswith("flow verify-pr"):
            continue
        allowed_run_ok = False
    for job in parsed["jobs"].values():
        if any(key not in allowed_job_keys for key in job.get("__extra_keys__", [])):
            allowed_run_ok = False
    install_ok = any(install_re.match(re.sub(r"\s+", " ", line)) for line in run_lines)
    verify_ok = True
    verify_found = False
    for job_id, job, step in job_steps:
        script = str(step.get("run") or "")
        lines = [
            _strip_shell_comment(line.strip())
            for line in script.replace("\\\n", " ").splitlines()
        ]
        lines = [line for line in lines if line]
        if not any(line.startswith("flow verify-pr") for line in lines):
            continue
        verify_found = True
        if len(lines) != 1:
            verify_ok = False
        if not _is_false_value(step.get("continue-on-error")):
            verify_ok = False
        if not _is_true_or_absent(step.get("if")):
            verify_ok = False
        if not _is_false_value(job.get("continue-on-error")):
            verify_ok = False
        if not _is_true_or_absent(job.get("if")):
            verify_ok = False
        for line in lines:
            if not line.startswith("flow verify-pr"):
                verify_ok = False
                continue
            if any(token in line for token in ("|", ";", "&", "<", ">", "--help", "$(", "`")):
                verify_ok = False
            if re.search(r"\$\(\(|\$\(|`", line):
                verify_ok = False
            env_map: dict[str, str] = {}
            for source in (
                parsed.get("env") or {},
                job.get("env") or {},
                step.get("env") or {},
            ):
                if isinstance(source, dict):
                    env_map.update({str(k): str(v) for k, v in source.items()})
            try:
                tokens = shlex.split(line)
            except ValueError:
                tokens = []
            flags: dict[str, str] = {}
            if tokens[:2] != ["flow", "verify-pr"]:
                verify_ok = False
            idx = 2
            allowed_flags = {"--repo", "--pr", "--token-env", "--default-branch"}
            while idx < len(tokens):
                token = tokens[idx]
                if token.startswith("--"):
                    if token not in allowed_flags or token in flags:
                        verify_ok = False
                    if idx + 1 < len(tokens) and not tokens[idx + 1].startswith("-"):
                        flags[token] = tokens[idx + 1]
                        idx += 2
                    else:
                        flags[token] = ""
                        verify_ok = False
                        idx += 1
                else:
                    verify_ok = False
                    idx += 1

            def resolve_arg(value: str) -> str:
                match = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", value or "")
                if match:
                    return env_map.get(match.group(1), "")
                return value or ""

            def is_event_expr(value: str, patterns: tuple[str, ...]) -> bool:
                resolved = _normalize_expr(resolve_arg(value)).strip()
                normalized = re.sub(r"\s+", " ", resolved)
                return any(re.fullmatch(pattern, normalized) for pattern in patterns)

            if "--pr" not in flags or not is_event_expr(
                flags.get("--pr", ""),
                (
                    r"\$\{\{\s*github\.event\.pull_request\.number\s*\}\}",
                    r"\$\{\{\s*github\.event\.number\s*\}\}",
                ),
            ):
                verify_ok = False
            if "--repo" not in flags or not is_event_expr(
                flags.get("--repo", ""),
                (r"\$\{\{\s*github\.repository\s*\}\}",),
            ):
                verify_ok = False
            if "--default-branch" in flags:
                if resolve_arg(flags["--default-branch"]) != expected_default_branch:
                    verify_ok = False
            if "--token-env" in flags:
                if not re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*", resolve_arg(flags["--token-env"])
                ):
                    verify_ok = False
    if not verify_found:
        verify_ok = False
    no_pinned = True
    for line in run_lines:
        compact = re.sub(r"[-_.\s]+", "", line.lower())
        if "flowguard" in compact:
            if install_re.match(re.sub(r"\s+", " ", line)):
                continue
            if line.startswith("flow verify-pr"):
                continue
            no_pinned = False
    for source in [
        parsed.get("env") or {},
        *[job.get("env") or {} for job in parsed["jobs"].values()],
        *[step.get("env") or {} for step in steps],
        *[step.get("with") or {} for step in steps],
    ]:
        if isinstance(source, dict):
            for value in source.values():
                compact = re.sub(r"[-_.\s]+", "", str(value).lower())
                if "flowguard" in compact:
                    no_pinned = False
    checks.append((
        "workflow.trusted_install",
        install_ok and verify_ok and no_pinned and allowed_run_ok and actions_ok,
        "must install flow-guard from the trusted base checkout (pip install --no-deps .) "
        "and run verify-pr as a single command without failure suppression",
    ))
    top_perms = parsed["permissions"]
    top_has_checks_write = top_perms.get("checks") == "write"
    verify_jobs = []
    non_verify_jobs = []
    for job in parsed["jobs"].values():
        is_verify_job = any(
            any(
                line.strip().startswith("flow verify-pr")
                for line in str(step.get("run") or "").splitlines()
            )
            for step in job.get("steps", [])
        )
        (verify_jobs if is_verify_job else non_verify_jobs).append(job)
    if not top_perms:
        perm_ok = True
    elif top_has_checks_write:
        perm_ok = _permissions_ok(top_perms, require_checks_write=True)
    else:
        perm_ok = _permissions_ok(top_perms, require_checks_write=False)
    verify_job_has_perms = False
    for job in verify_jobs:
        job_perms = job.get("permissions")
        if job_perms is None:
            if not top_has_checks_write:
                perm_ok = False
            continue
        verify_job_has_perms = True
        if not _permissions_ok(job_perms, require_checks_write=True):
            perm_ok = False
    if not verify_job_has_perms and not top_has_checks_write:
        perm_ok = False
    for job in non_verify_jobs:
        job_perms = job.get("permissions")
        if job_perms is None:
            if top_has_checks_write:
                perm_ok = False
            continue
        if not _permissions_ok(job_perms, require_checks_write=False):
            perm_ok = False
    checks.append((
        "workflow.permissions",
        perm_ok,
        "must request checks: write and read-only scopes only (workflow and job level)",
    ))
    return checks


def _codeowners_checks(codeowners: str, human_actors: tuple[str, ...]) -> list[tuple[str, bool, str]]:
    from flow.application.services.verify_service import _codeowners_match

    rules: list[tuple[str, list[str]]] = []
    for raw in codeowners.splitlines():
        line = _strip_comment(raw).strip()
        if not line:
            continue
        parts = line.split()
        rules.append((parts[0], parts[1:]))
    representative = [
        ".github/workflows/x.yml",
        ".github/workflows/sub/x.yml",
        ".github/CODEOWNERS",
        "CODEOWNERS",
        "docs/CODEOWNERS",
        ".agents/flow.json",
        "README.md",
    ]
    missing = [
        path for path in representative
        if not any(_codeowners_match(pattern, path) for pattern, _ in rules)
    ]
    owners = {a.lstrip("@").casefold() for a in human_actors}
    bad_owners: list[str] = []
    for pattern, rule_owners in rules:
        from flow.application.services.verify_service import _codeowners_pattern_valid

        if not _codeowners_pattern_valid(pattern):
            bad_owners.append(f"{pattern} (invalid pattern)")
            continue
        if not rule_owners:
            bad_owners.append(f"{pattern} (no owner)")
            continue
        for owner in rule_owners:
            if owner.startswith("@@"):
                bad_owners.append(f"{pattern} ({owner}: invalid owner syntax)")
                continue
            if owner.startswith("@"):
                login = owner[1:]
                if not login or "/" in login:
                    bad_owners.append(f"{pattern} ({owner}: team owners unsupported)")
                elif login.casefold() not in owners:
                    bad_owners.append(f"{pattern} ({owner}: not a configured human actor)")
                continue
            if "@" in owner:
                bad_owners.append(f"{pattern} ({owner}: email owners unsupported)")
                continue
            bad_owners.append(f"{pattern} ({owner}: owner must start with @)")
    return [
        (
            "codeowners.coverage",
            not missing,
            "ok" if not missing else f"CODEOWNERS missing coverage for: {', '.join(missing)}",
        ),
        (
            "codeowners.owners",
            bool(rules) and not bad_owners,
            "ok" if rules and not bad_owners
            else "every CODEOWNERS owner must be a configured human user (no teams): "
            + "; ".join(bad_owners),
        ),
    ]


def run_doctor(
    trusted: TrustedConfig,
    forge: Any,
    tracker: Any | None = None,
    expected_labels: list[str] | None = None,
    expected_branches: list[str] | None = None,
) -> DoctorReport:
    report = DoctorReport([])

    # Configuration completeness — report missing/empty settings before touching the API.
    report.add(
        "config.human_actors",
        bool(trusted.human_actors),
        "ok" if trusted.human_actors else "trusted config must list at least one human actor",
    )
    report.add(
        "config.required_checks",
        bool(trusted.required_checks),
        "ok" if trusted.required_checks else "trusted config must list at least one required check",
    )
    report.add(
        "config.integration_id",
        isinstance(trusted.integration_id, int) and trusted.integration_id > 0,
        "ok" if isinstance(trusted.integration_id, int) and trusted.integration_id > 0
        else "trusted config must pin a positive integration_id",
    )
    report.add(
        "config.token_env",
        bool(trusted.token_env),
        "ok" if trusted.token_env else "trusted config must name token_env",
    )
    report.add(
        "config.default_branch",
        bool(trusted.default_branch),
        "ok" if trusted.default_branch else "trusted config must name default_branch",
    )

    # Identity must be derivable; otherwise every actor check is meaningless.
    try:
        identity = forge.whoami()
        report.add("identity", bool(identity), f"authenticated as {identity}")
    except Exception as exc:
        report.add("identity", False, f"whoami failed: {exc}")
        return report

    # Token permissions: fail closed if unreadable, reject anything not explicitly read-only.
    try:
        perms = forge.get_token_permissions()
    except Exception as exc:
        report.add("token.permissions", False, f"cannot read token permissions: {exc}")
        perms = None
    if perms is None:
        if hasattr(forge, "is_fine_grained_token") and forge.is_fine_grained_token():
            attestation = (trusted.token_attestation or "").strip().casefold()
            probe = getattr(forge, "probe_fine_grained_permissions", None)
            if not callable(probe):
                report.add(
                    "token.permissions",
                    False,
                    "fine-grained token permissions cannot be probed (fail closed)",
                )
            elif attestation != "read-only":
                report.add(
                    "token.permissions",
                    False,
                    "fine-grained token write scopes are not introspectable; "
                    "set token_attestation to 'read-only' in trusted config after manual verification",
                )
            else:
                try:
                    ok, detail = probe()
                except Exception as exc:
                    report.add(
                        "token.permissions",
                        False,
                        f"fine-grained token probe failed: {exc}",
                    )
                else:
                    report.add("token.permissions", bool(ok), detail)
        else:
            report.add("token.permissions", False, "token permissions unreadable (fail closed)")
    elif not isinstance(perms, dict):
        report.add("token.permissions", False, "token permissions malformed (fail closed)")
    else:
        bad: list[str] = []
        for name, level in perms.items():
            if (
                str(level).lower() != "read"
                or name in FORBIDDEN_TOKEN_PERMISSIONS
                or str(name).endswith(":write")
                or not (
                    name in READ_ONLY_SCOPES
                    or str(name).startswith("read:")
                    or str(name).endswith(":read")
                )
            ):
                bad.append(f"{name}:{level}")
        bad = sorted(set(bad))
        report.add(
            "token.permissions",
            not bad,
            "least privilege ok" if not bad else f"excessive permissions: {', '.join(bad)}",
        )

    # Ruleset / branch protection verification.
    try:
        ruleset = forge.get_ruleset(trusted.default_branch)
    except Exception as exc:
        report.add("ruleset.readable", False, f"cannot read ruleset: {exc}")
        ruleset = None
    if ruleset is None:
        report.add("ruleset.readable", False, "ruleset unreadable or missing (fail closed)")
    else:
        report.add("ruleset.readable", True, "")
        report.add(
            "ruleset.active",
            ruleset.get("enforcement") == "active",
            f"enforcement={ruleset.get('enforcement')!r}",
        )
        report.add(
            "ruleset.target",
            ruleset.get("target") in ("~DEFAULT_BRANCH", trusted.default_branch),
            f"target={ruleset.get('target')!r}",
        )

        rules = ruleset.get("rules", {}) or {}
        pr = rules.get("pull_request", {}) or {}
        review_count = pr.get("required_approving_review_count")
        report.add(
            "ruleset.review",
            isinstance(review_count, int)
            and not isinstance(review_count, bool)
            and review_count >= 1,
            f"required_approving_review_count={review_count!r}",
        )
        report.add(
            "ruleset.dismiss_stale",
            pr.get("dismiss_stale_reviews_on_push") is True,
            "dismiss_stale_reviews_on_push must be true",
        )
        report.add(
            "ruleset.last_push_approval",
            pr.get("require_last_push_approval") is True,
            "require_last_push_approval must be true",
        )
        report.add(
            "ruleset.code_owner_review",
            pr.get("require_code_owner_review") is True,
            "require_code_owner_review must be true",
        )
        report.add(
            "ruleset.thread_resolution",
            pr.get("required_review_thread_resolution") is True,
            "required_review_thread_resolution must be true",
        )
        report.add(
            "ruleset.strict_status_checks",
            rules.get("strict_required_status_checks_policy") is True,
            "strict_required_status_checks_policy must be true",
        )
        report.add(
            "ruleset.non_fast_forward",
            rules.get("non_fast_forward") is True,
            "non_fast_forward rule required",
        )
        report.add(
            "ruleset.deletion",
            rules.get("deletion") is True,
            "deletion rule required",
        )

        checks = rules.get("required_status_checks", []) or []
        check_names = {c.get("context") for c in checks if isinstance(c, dict)}
        missing = [c for c in trusted.required_checks if c not in check_names]
        report.add(
            "ruleset.required_checks",
            not missing,
            "ok" if not missing else f"missing required checks: {', '.join(missing)}",
        )
        if trusted.integration_id is not None:
            wrong = [
                c.get("context") for c in checks
                if isinstance(c, dict)
                and c.get("context") in trusted.required_checks
                and c.get("integration_id") != trusted.integration_id
            ]
            report.add(
                "ruleset.integration_id",
                not wrong,
                "ok" if not wrong else f"integration_id mismatch: {', '.join(map(str, wrong))}",
            )
        else:
            report.add("ruleset.integration_id", False, "trusted config must pin integration_id")

        bypass = ruleset.get("bypass_actors", []) or []
        report.add(
            "ruleset.bypass",
            not bypass,
            "ok" if not bypass else f"bypass actors are not allowed: {', '.join(map(str, bypass))}",
        )

        tag_rules = ruleset.get("tag_rules", {}) or {}
        report.add(
            "ruleset.tags",
            tag_rules.get("block_non_human") is True,
            "tag creation/update/deletion must be blocked for non-human actors",
        )

    if trusted.default_branch != "main":
        report.add(
            "config.default_branch",
            False,
            "built-in process machines require default_branch 'main'",
        )
    for extra_branch in expected_branches or []:
        if extra_branch == trusted.default_branch:
            continue
        try:
            extra = forge.get_ruleset(extra_branch)
        except Exception as exc:
            report.add(
                f"ruleset.branch.{extra_branch}", False, f"cannot read ruleset: {exc}"
            )
            continue
        if extra is None:
            report.add(
                f"ruleset.branch.{extra_branch}", False, "ruleset missing (fail closed)"
            )
            continue
        extra_rules = extra.get("rules") or {}
        extra_pr = extra_rules.get("pull_request") or {}
        extra_review = extra_pr.get("required_approving_review_count")
        extra_checks = extra_rules.get("required_status_checks", []) or []
        extra_check_names = {
            c.get("context") for c in extra_checks if isinstance(c, dict)
        }
        extra_missing = [
            c for c in trusted.required_checks if c not in extra_check_names
        ]
        extra_wrong_integration = [
            c.get("context") for c in extra_checks
            if isinstance(c, dict)
            and c.get("context") in trusted.required_checks
            and c.get("integration_id") != trusted.integration_id
        ]
        ok = (
            extra.get("enforcement") == "active"
            and isinstance(extra_review, int)
            and not isinstance(extra_review, bool)
            and extra_review >= 1
            and extra_pr.get("dismiss_stale_reviews_on_push") is True
            and extra_pr.get("require_last_push_approval") is True
            and extra_pr.get("require_code_owner_review") is True
            and extra_pr.get("required_review_thread_resolution") is True
            and extra_rules.get("strict_required_status_checks_policy") is True
            and extra_rules.get("non_fast_forward") is True
            and extra_rules.get("deletion") is True
            and not extra_missing
            and not extra_wrong_integration
            and not (extra.get("bypass_actors") or [])
        )
        report.add(
            f"ruleset.branch.{extra_branch}",
            ok,
            "active with full protection" if ok
            else "branch must have an active ruleset with review, required checks "
            "pinned to integration_id, strict checks, non-fast-forward, deletion and no bypass actors",
        )

    # Repository merge settings.
    try:
        settings = forge.get_repo_settings()
    except Exception as exc:
        report.add("repo.settings", False, f"cannot read repo settings: {exc}")
        settings = None
    if settings is None:
        report.add("repo.settings", False, "repo settings unreadable (fail closed)")
    else:
        ok = (
            settings.get("allow_squash_merge") is True
            and settings.get("allow_merge_commit") is False
            and settings.get("allow_rebase_merge") is False
            and settings.get("delete_branch_on_merge") is True
            and settings.get("allow_auto_merge") is False
        )
        report.add(
            "repo.settings",
            ok,
            "squash-only · delete head branch · no auto-merge" if ok
            else "expected squash-only, delete_branch_on_merge=true, allow_auto_merge=false",
        )
        report.add(
            "repo.default_branch",
            settings.get("default_branch") == trusted.default_branch,
            f"default_branch={settings.get('default_branch')!r}",
        )

    # Actions default workflow permissions.
    try:
        wf_perms = forge.get_workflow_permissions()
    except Exception as exc:
        report.add("actions.permissions", False, f"cannot read Actions permissions: {exc}")
        wf_perms = None
    if wf_perms is None:
        report.add("actions.permissions", False, "Actions workflow permissions unreadable (fail closed)")
    else:
        ok = (
            wf_perms.get("default_workflow_permissions") == "read"
            and wf_perms.get("can_approve_pull_request_reviews") is False
        )
        report.add(
            "actions.permissions",
            ok,
            "read-only default · no PR approvals" if ok
            else "expected read-only default workflow permissions and no PR approvals",
        )

    # Public repositories block pull_request_target by default (since 2026-12-02);
    # require an active Actions event policy for the verifier workflow.
    repo_settings_for_policy: dict[str, Any] = {}
    try:
        if hasattr(forge, "get_repo_settings"):
            repo_settings_for_policy = forge.get_repo_settings() or {}
    except Exception:
        repo_settings_for_policy = {}
    if not bool(repo_settings_for_policy.get("private", False)):
        try:
            policies = forge.list_actions_policies()
        except Exception as exc:
            report.add(
                "actions.event_policy",
                False,
                f"cannot read Actions policies: {exc}",
            )
        else:
            allowed = False
            for policy in policies:
                if policy.get("enforcement") != "active":
                    continue
                workflow_path = (
                    (policy.get("conditions") or {}).get("workflow_path") or {}
                )
                includes = workflow_path.get("include", []) or []
                excludes = workflow_path.get("exclude", []) or []
                import fnmatch

                target = ".github/workflows/flow-guard-verify.yml"
                if not any(fnmatch.fnmatch(target, str(p)) for p in includes):
                    continue
                if any(fnmatch.fnmatch(target, str(p)) for p in excludes):
                    continue
                for rule in policy.get("rules", []) or []:
                    if rule.get("type") != "restrict_action_events":
                        continue
                    if "pull_request_target" in (
                        (rule.get("parameters") or {}).get("allowed_events", []) or []
                    ):
                        allowed = True
            report.add(
                "actions.event_policy",
                allowed,
                "ok" if allowed else "pull_request_target is not allowed by an Actions policy",
            )

    # Trusted verifier workflow on the protected base branch.
    workflow = None
    try:
        workflow = forge.get_file_content(
            ".github/workflows/flow-guard-verify.yml", trusted.default_branch
        )
    except Exception as exc:
        report.add("workflow.readable", False, f"cannot read verifier workflow: {exc}")
    workflow_files: dict[str, str] = {}
    if not workflow:
        report.add(
            "workflow.readable",
            False,
            "missing .github/workflows/flow-guard-verify.yml on the base branch",
        )
    else:
        report.add("workflow.readable", True, "")
        workflow_files[".github/workflows/flow-guard-verify.yml"] = workflow
        for name, ok, detail in _workflow_checks(
            workflow, expected_default_branch=trusted.default_branch
        ):
            report.add(name, ok, detail)

    # Required check contexts may live in the verifier workflow or in a CI workflow.
    lister = getattr(forge, "list_workflow_files", None)
    if callable(lister):
        try:
            paths = lister(trusted.default_branch)
        except Exception as exc:
            report.add("workflows.readable", False, f"cannot list workflows: {exc}")
            paths = []
        for path in paths:
            if path in workflow_files:
                continue
            try:
                content = forge.get_file_content(path, trusted.default_branch)
            except Exception as exc:
                report.add("workflows.readable", False, f"cannot read {path}: {exc}")
                content = None
            if content is None or not content.strip():
                report.add(
                    "workflows.readable",
                    False,
                    f"listed workflow {path} is missing/empty/unreadable",
                )
            else:
                workflow_files[path] = content
    contexts: set[str] = set()
    for content in workflow_files.values():
        contexts |= _workflow_job_contexts(content)
    extra_decoy = False
    for path, content in workflow_files.items():
        if path == ".github/workflows/flow-guard-verify.yml":
            continue
        parsed_extra = _parse_workflow(content)
        if parsed_extra.get("syntax_error"):
            extra_decoy = True
        if not parsed_extra.get("jobs") and not parsed_extra.get("triggers"):
            extra_decoy = True
        for job_id, job in parsed_extra["jobs"].items():
            name = str(job.get("name") or job_id).strip()
            if name == "flow-guard/verify" or "${{" in name or str(job_id).strip() == "flow-guard/verify":
                extra_decoy = True
    missing_checks = [c for c in trusted.required_checks if c not in contexts]
    report.add(
        "workflows.required_checks",
        not missing_checks and not extra_decoy,
        "ok" if not missing_checks and not extra_decoy
        else (
            "required checks not defined by any workflow: " + ", ".join(missing_checks)
            if missing_checks
            else "flow-guard/verify must be produced only by the verifier workflow job"
        ),
    )

    # CODEOWNERS on the protected base branch.
    codeowners = None
    try:
        for candidate in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
            content = forge.get_file_content(candidate, trusted.default_branch)
            if content is not None:
                codeowners = content
                break
    except Exception as exc:
        report.add("codeowners.readable", False, f"cannot read CODEOWNERS: {exc}")
    if codeowners is None or not codeowners.strip():
        report.add("codeowners.readable", False, "CODEOWNERS missing/empty on the base branch")
    else:
        report.add("codeowners.readable", True, "")
        for name, ok, detail in _codeowners_checks(codeowners, trusted.human_actors):
            report.add(name, ok, detail)

    # Labels from the process state map.
    if expected_labels:
        try:
            names = {l.get("name") for l in forge.list_labels()}
        except Exception as exc:
            report.add("labels", False, f"cannot list labels: {exc}")
        else:
            missing_labels = [l for l in expected_labels if l not in names]
            report.add(
                "labels",
                not missing_labels,
                "ok" if not missing_labels
                else f"missing labels: {', '.join(missing_labels)}",
            )
    return report
