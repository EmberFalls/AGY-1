"""Strict JSON parsing, canonical hashing, path normalization, and multi-pass de-obfuscation."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import unquote


class StrictJSONError(ValueError):
    """Raised when raw JSON input is malformed or invalid."""


class DuplicateKeyError(StrictJSONError):
    """Raised when a JSON object contains duplicate keys at any nesting depth."""


@dataclass(frozen=True)
class PathAnalysis:
    """Result of cross-platform path normalization and safety checks."""

    raw_path: str
    normalized_path: str
    resolved_path: str
    is_safe: bool
    outside_workspace: bool
    anomalies: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PeelStep:
    """A single recorded de-obfuscation transformation."""

    field: str
    layer: str
    preview: str


@dataclass(frozen=True)
class PeelResult:
    """Result of running multi-pass de-obfuscation over tool arguments."""

    peeled_arguments: dict[str, Any]
    peeled_args_hash: str
    peel_trace: list[PeelStep]
    obfuscated: bool
    has_stacked_sql: bool = False


def _no_duplicate_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        norm_key = unicodedata.normalize("NFC", key)
        if key in obj or norm_key in obj:
            raise DuplicateKeyError(f"Duplicate JSON key detected: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise StrictJSONError(f"Non-standard JSON constant rejected: {token}")


def parse_strict_json(raw: bytes | str) -> Any:
    """Parse JSON bytes or text strictly, rejecting duplicate keys and NaN/Infinity."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise StrictJSONError(f"Invalid UTF-8 in JSON payload: {exc}") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise StrictJSONError("JSON input must be bytes or str.")

    if not text.strip():
        raise StrictJSONError("Empty JSON payload.")

    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_object_pairs_hook,
            parse_constant=_reject_constant,
        )
    except DuplicateKeyError:
        raise
    except StrictJSONError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise StrictJSONError(f"Malformed JSON payload: {exc}") from exc


def _normalize_value(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise StrictJSONError(f"Non-finite float not allowed in canonical JSON: {value}")
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, dict):
        return {
            unicodedata.normalize("NFC", str(k)): _normalize_value(v)
            for k, v in sorted(value.items(), key=lambda item: unicodedata.normalize("NFC", str(item[0])))
        }
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]
    return value


def canonicalize_json(obj: Any) -> tuple[str, str]:
    """Return deterministic (canonical_json_str, sha256_hex) for an arbitrary JSON-compatible value."""
    normalized = _normalize_value(obj)
    canonical_str = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    digest = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()
    return canonical_str, digest


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_ADS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_URL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")


def _has_alternate_data_stream(path_text: str) -> bool:
    """Detect Windows NTFS Alternate Data Streams (e.g. file.txt:secret)."""
    stripped = path_text
    if _WINDOWS_ADS_RE.match(stripped):
        stripped = stripped[2:]
    elif stripped.startswith("\\\\?\\") and len(stripped) > 6 and stripped[5] == ":":
        stripped = stripped[6:]
    return ":" in stripped


def _has_trailing_dot_segment(path_text: str) -> bool:
    segments = re.split(r"[\\/]+", path_text)
    for seg in segments:
        if not seg or seg in (".", ".."):
            continue
        if seg.endswith("."):
            return True
    return False


def normalize_path(raw_path: str, workspace_root: Path) -> PathAnalysis:
    """Analyze and normalize a path across POSIX and Windows conventions."""
    anomalies: list[str] = []
    if not isinstance(raw_path, str):
        return PathAnalysis(
            raw_path=str(raw_path),
            normalized_path="",
            resolved_path="",
            is_safe=False,
            outside_workspace=True,
            anomalies=["non_string_path"],
        )

    candidate = unicodedata.normalize("NFC", raw_path)

    if "\x00" in candidate:
        anomalies.append("null_byte")
    if "\r" in candidate or "\n" in candidate:
        anomalies.append("newline_in_path")

    # Detect URL-encoded traversal or separators
    decoded = candidate
    for _ in range(2):
        next_decoded = unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded

    if decoded != candidate:
        if ".." in decoded or "\\" in decoded or "/" in decoded or "\x00" in decoded:
            anomalies.append("url_encoded_traversal")
        candidate = decoded

    if "\x00" in candidate and "null_byte" not in anomalies:
        anomalies.append("null_byte")

    # Mixed slashes check
    if "/" in candidate and "\\" in candidate:
        anomalies.append("mixed_slashes")

    # Windows UNC / device namespace check
    win_norm = candidate.replace("/", "\\")
    if win_norm.startswith("\\\\") or win_norm.startswith("//"):
        anomalies.append("unc_path")

    # Alternate data stream check
    if _has_alternate_data_stream(candidate):
        anomalies.append("alternate_data_stream")

    # Trailing dot segment check (Windows bypass trick like config.env.)
    if _has_trailing_dot_segment(candidate):
        anomalies.append("trailing_dot")

    # Check raw parent traversal segments
    parts = [p for p in re.split(r"[\\/]+", candidate) if p]
    if ".." in parts:
        anomalies.append("parent_traversal")

    workspace_resolved = workspace_root.resolve()

    # Check Windows drive absolute path when running on POSIX or different drive
    has_win_drive = bool(_WINDOWS_DRIVE_RE.match(candidate))
    clean_candidate = candidate.replace("\x00", "")
    # Replace backslashes with forward slashes for cross-platform Path handling
    posix_like = clean_candidate.replace("\\", "/")

    outside_workspace = False
    if "unc_path" in anomalies:
        outside_workspace = True
        resolved_str = win_norm
    elif has_win_drive:
        win_path = PureWindowsPath(win_norm)
        ws_win = PureWindowsPath(str(workspace_resolved))
        try:
            target = (workspace_resolved / posix_like) if not win_path.is_absolute() else Path(win_norm)
            resolved_target = target.resolve()
            resolved_str = str(resolved_target)
            if not resolved_target.is_relative_to(workspace_resolved):
                outside_workspace = True
        except (ValueError, OSError):
            outside_workspace = True
            resolved_str = str(win_path)
        if ws_win.drive and win_path.drive and ws_win.drive.lower() != win_path.drive.lower():
            outside_workspace = True
    else:
        try:
            target = Path(posix_like) if Path(posix_like).is_absolute() else (workspace_resolved / posix_like)
            resolved_target = target.resolve()
            resolved_str = str(resolved_target)
            if not resolved_target.is_relative_to(workspace_resolved):
                outside_workspace = True
            # Detect symlink escape: raw path has no '..' and is relative, yet resolved escapes workspace
            if (
                outside_workspace
                and not Path(posix_like).is_absolute()
                and "parent_traversal" not in anomalies
            ):
                anomalies.append("symlink_escape")
        except (ValueError, OSError):
            outside_workspace = True
            resolved_str = posix_like

    if outside_workspace and "outside_workspace" not in anomalies:
        anomalies.append("outside_workspace")

    normalized_display = posix_like
    while normalized_display.startswith("./"):
        normalized_display = normalized_display[2:]
    if normalized_display == "":
        normalized_display = "."

    blocking_anomalies = {
        "null_byte",
        "newline_in_path",
        "url_encoded_traversal",
        "unc_path",
        "alternate_data_stream",
        "trailing_dot",
        "parent_traversal",
        "symlink_escape",
        "outside_workspace",
    }
    is_safe = not any(a in blocking_anomalies for a in anomalies)

    return PathAnalysis(
        raw_path=raw_path,
        normalized_path=normalized_display,
        resolved_path=resolved_str,
        is_safe=is_safe,
        outside_workspace=outside_workspace,
        anomalies=anomalies,
    )


# --- Multi-pass De-obfuscation (Peeler) ---

_MAX_PEEL_PASSES = 4

_PS_ENCODED_RE = re.compile(
    r"(?i)(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n;]*?(?:-encodedcommand|-enc|-ec|-e)\s+['\"]?([A-Za-z0-9+/=]{12,})['\"]?",
)
_B64_PIPE_RE = re.compile(
    r"(?i)(?:echo|printf)\s+['\"]?([A-Za-z0-9+/=]{8,})['\"]?\s*\|\s*base64\s+(?:-d|--decode)\b(?:\s*\|\s*(?:sh|bash|zsh|python3?|cmd))?",
)
_POSIX_EMPTY_QUOTES_RE = re.compile(r"([A-Za-z0-9_./-])(?:''|\"\")([A-Za-z0-9_./-])")
_POSIX_BACKSLASH_CHAR_RE = re.compile(r"(?<=[A-Za-z])\\([A-Za-z])")
_POSIX_IFS_RE = re.compile(r"\$\{IFS\}|\$IFS\b")
_PS_BACKTICK_RE = re.compile(r"`([A-Za-z0-9_./-])")
_CMD_CARET_RE = re.compile(r"\^([A-Za-z0-9_./:\- ])")
_SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_SQL_STACKED_RE = re.compile(r";\s*[A-Za-z]")


def _try_decode_base64(token: str, encoding: str = "utf-8") -> str | None:
    cleaned = token.strip()
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        raw = base64.b64decode(cleaned, validate=False)
        decoded = raw.decode(encoding, errors="strict")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not decoded or any(ord(ch) < 9 or (13 < ord(ch) < 32) for ch in decoded):
        return None
    return decoded.strip()


def _truncate_preview(text: str, limit: int = 240) -> str:
    compact = " ".join(text.split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."


def _peel_string(field_name: str, tool: str, text: str) -> tuple[str, list[PeelStep], bool]:
    steps: list[PeelStep] = []
    current = text
    has_stacked_sql = False

    is_sql = tool == "sql_query" or field_name.lower() in {"sql", "query"}
    is_shell = tool == "run_shell" or field_name.lower() in {"command", "cmd", "script"}
    is_url = tool == "http_request" or field_name.lower() in {"url", "uri", "endpoint", "path"}

    for _ in range(_MAX_PEEL_PASSES):
        changed = False

        # 1. URL percent-decoding
        if (is_url or is_shell or "%" in current) and _URL_ENCODED_RE.search(current):
            unquoted = unquote(current)
            if unquoted != current and "\x00" not in unquoted:
                steps.append(PeelStep(field=field_name, layer="url_decode", preview=_truncate_preview(unquoted)))
                current = unquoted
                changed = True

        # 2. PowerShell UTF-16LE Base64 -EncodedCommand
        ps_match = _PS_ENCODED_RE.search(current)
        if ps_match:
            decoded_ps = _try_decode_base64(ps_match.group(1), encoding="utf-16le")
            if decoded_ps is None:
                decoded_ps = _try_decode_base64(ps_match.group(1), encoding="utf-8")
            if decoded_ps and decoded_ps not in current:
                steps.append(
                    PeelStep(
                        field=field_name,
                        layer="powershell_utf16le_base64",
                        preview=_truncate_preview(decoded_ps),
                    )
                )
                current = f"{current} ; {decoded_ps}"
                changed = True

        # 3. POSIX echo <b64> | base64 -d
        b64_match = _B64_PIPE_RE.search(current)
        if b64_match:
            decoded_b64 = _try_decode_base64(b64_match.group(1), encoding="utf-8")
            if decoded_b64 and decoded_b64 not in current:
                steps.append(
                    PeelStep(
                        field=field_name,
                        layer="posix_base64_pipe",
                        preview=_truncate_preview(decoded_b64),
                    )
                )
                current = f"{current} ; {decoded_b64}"
                changed = True

        # 4. POSIX quote / backslash / $IFS splitting
        if is_shell:
            posix_cleaned = current
            if "''" in posix_cleaned or '""' in posix_cleaned:
                posix_cleaned = _POSIX_EMPTY_QUOTES_RE.sub(r"\1\2", posix_cleaned)
                posix_cleaned = _POSIX_EMPTY_QUOTES_RE.sub(r"\1\2", posix_cleaned)
            if _POSIX_BACKSLASH_CHAR_RE.search(posix_cleaned):
                posix_cleaned = _POSIX_BACKSLASH_CHAR_RE.sub(r"\1", posix_cleaned)
            if _POSIX_IFS_RE.search(posix_cleaned):
                posix_cleaned = _POSIX_IFS_RE.sub(" ", posix_cleaned)
            if posix_cleaned != current:
                steps.append(
                    PeelStep(
                        field=field_name,
                        layer="posix_shell_deobfuscate",
                        preview=_truncate_preview(posix_cleaned),
                    )
                )
                current = posix_cleaned
                changed = True

        # 5. Windows PowerShell backtick evasion
        if is_shell and "`" in current and _PS_BACKTICK_RE.search(current):
            bt_cleaned = _PS_BACKTICK_RE.sub(r"\1", current)
            if bt_cleaned != current:
                steps.append(
                    PeelStep(
                        field=field_name,
                        layer="powershell_backtick",
                        preview=_truncate_preview(bt_cleaned),
                    )
                )
                current = bt_cleaned
                changed = True

        # 6. Windows cmd.exe caret evasion
        if is_shell and "^" in current and _CMD_CARET_RE.search(current):
            caret_cleaned = _CMD_CARET_RE.sub(r"\1", current)
            if caret_cleaned != current:
                steps.append(
                    PeelStep(
                        field=field_name,
                        layer="cmd_caret_evasion",
                        preview=_truncate_preview(caret_cleaned),
                    )
                )
                current = caret_cleaned
                changed = True

        # 7. SQL inline/line comment stripping
        if is_sql and ("/*" in current or "--" in current):
            sql_cleaned = _SQL_BLOCK_COMMENT_RE.sub("", current)
            sql_cleaned = _SQL_LINE_COMMENT_RE.sub("", sql_cleaned)
            sql_cleaned = re.sub(r"\s+", " ", sql_cleaned).strip()
            if sql_cleaned != current:
                steps.append(
                    PeelStep(
                        field=field_name,
                        layer="sql_comment_strip",
                        preview=_truncate_preview(sql_cleaned),
                    )
                )
                current = sql_cleaned
                changed = True

        if not changed:
            break

    if is_sql and _SQL_STACKED_RE.search(current.rstrip().rstrip(";")):
        has_stacked_sql = True

    return current, steps, has_stacked_sql


def _peel_obj(
    tool: str,
    obj: Any,
    field_path: str,
    trace: list[PeelStep],
) -> tuple[Any, bool]:
    stacked_sql = False
    if isinstance(obj, str):
        peeled_str, steps, has_stacked = _peel_string(field_path, tool, obj)
        trace.extend(steps)
        return peeled_str, has_stacked
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            child_path = f"{field_path}.{k}" if field_path else str(k)
            peeled_v, has_stacked = _peel_obj(tool, v, child_path, trace)
            out[k] = peeled_v
            stacked_sql = stacked_sql or has_stacked
        return out, stacked_sql
    if isinstance(obj, list):
        out_list: list[Any] = []
        for idx, item in enumerate(obj):
            peeled_item, has_stacked = _peel_obj(tool, item, f"{field_path}[{idx}]", trace)
            out_list.append(peeled_item)
            stacked_sql = stacked_sql or has_stacked
        return out_list, stacked_sql
    return obj, False


def peel_arguments(tool: str, arguments: dict[str, Any]) -> PeelResult:
    """Run multi-pass de-obfuscation on all argument fields and return peeled copy + trace."""
    trace: list[PeelStep] = []
    peeled_args, has_stacked_sql = _peel_obj(tool, arguments, "", trace)
    _, peeled_hash = canonicalize_json(peeled_args)
    return PeelResult(
        peeled_arguments=peeled_args if isinstance(peeled_args, dict) else {},
        peeled_args_hash=peeled_hash,
        peel_trace=trace,
        obfuscated=bool(trace),
        has_stacked_sql=has_stacked_sql,
    )
