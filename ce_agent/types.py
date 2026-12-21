"""Value types, AoB pattern compilation, and address expression parsing."""

from __future__ import annotations

import math
import re
import struct
from dataclasses import dataclass
from typing import Any, Optional, Tuple


@dataclass(frozen=True)
class ValueTypeSpec:
    name: str
    fmt: Optional[str]
    size: int  # 0 for variable-length types
    default_align: int
    is_float: bool = False
    is_signed: bool = False
    is_string: bool = False
    is_bytes: bool = False


VALUE_TYPES: dict[str, ValueTypeSpec] = {
    "int8": ValueTypeSpec("int8", "<b", 1, 1, is_signed=True),
    "uint8": ValueTypeSpec("uint8", "<B", 1, 1),
    "int16": ValueTypeSpec("int16", "<h", 2, 2, is_signed=True),
    "uint16": ValueTypeSpec("uint16", "<H", 2, 2),
    "int32": ValueTypeSpec("int32", "<i", 4, 4, is_signed=True),
    "uint32": ValueTypeSpec("uint32", "<I", 4, 4),
    "int64": ValueTypeSpec("int64", "<q", 8, 8, is_signed=True),
    "uint64": ValueTypeSpec("uint64", "<Q", 8, 8),
    "float": ValueTypeSpec("float", "<f", 4, 4, is_float=True, is_signed=True),
    "double": ValueTypeSpec("double", "<d", 8, 4, is_float=True, is_signed=True),
    "string_ascii": ValueTypeSpec("string_ascii", None, 0, 1, is_string=True),
    "string_utf8": ValueTypeSpec("string_utf8", None, 0, 1, is_string=True),
    "string_utf16": ValueTypeSpec("string_utf16", None, 0, 2, is_string=True),
    "aob": ValueTypeSpec("aob", None, 0, 1, is_bytes=True),
    "bytes": ValueTypeSpec("bytes", None, 0, 1, is_bytes=True),
}

TYPE_ALIASES: dict[str, str] = {
    "i8": "int8",
    "s8": "int8",
    "byte": "uint8",
    "u8": "uint8",
    "i16": "int16",
    "s16": "int16",
    "short": "int16",
    "u16": "uint16",
    "ushort": "uint16",
    "2bytes": "int16",
    "i32": "int32",
    "s32": "int32",
    "int": "int32",
    "4bytes": "int32",
    "u32": "uint32",
    "uint": "uint32",
    "dword": "uint32",
    "i64": "int64",
    "s64": "int64",
    "long": "int64",
    "8bytes": "int64",
    "u64": "uint64",
    "ulong": "uint64",
    "qword": "uint64",
    "f32": "float",
    "single": "float",
    "f64": "double",
    "str": "string_utf8",
    "string": "string_utf8",
    "ascii": "string_ascii",
    "utf8": "string_utf8",
    "utf16": "string_utf16",
    "wstring": "string_utf16",
    "unicode": "string_utf16",
    "pattern": "aob",
    "hex": "bytes",
    "all": "all_numeric",
}

ALL_NUMERIC_TYPES: tuple[str, ...] = ("int32", "int64", "float", "double")

SCAN_MODES: set[str] = {
    "exact",
    "range",
    "unknown_initial",
    "changed",
    "unchanged",
    "increased",
    "decreased",
    "increased_by",
    "decreased_by",
    "approx",
    "not_equal",
    "greater_than",
    "less_than",
}


def normalize_type(value_type: str) -> str:
    key = (value_type or "int32").strip().lower()
    if key in TYPE_ALIASES:
        key = TYPE_ALIASES[key]
    if key == "all_numeric" or key in VALUE_TYPES:
        return key
    raise ValueError(
        f"Unsupported value_type '{value_type}'. "
        f"Valid: {sorted(list(VALUE_TYPES.keys()) + ['all_numeric'])}"
    )


def get_type_spec(value_type: str) -> ValueTypeSpec:
    norm = normalize_type(value_type)
    if norm == "all_numeric":
        raise ValueError("all_numeric is a multi-type scan mode, not a single ValueTypeSpec")
    return VALUE_TYPES[norm]


def parse_number(raw: Any, spec: ValueTypeSpec) -> int | float:
    if isinstance(raw, bool):
        return int(raw)
    if isinstance(raw, (int, float)):
        return float(raw) if spec.is_float else int(raw)
    text = str(raw).strip()
    if spec.is_float:
        return float(text)
    if text.lower().startswith(("0x", "-0x", "+0x")):
        return int(text, 16)
    return int(text, 0)


def parse_int_auto(raw: Any) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    text = str(raw).strip()
    if not text:
        raise ValueError("Empty integer string")
    neg = False
    if text.startswith("-"):
        neg = True
        text = text[1:].strip()
    elif text.startswith("+"):
        text = text[1:].strip()
    if text.lower().startswith("0x"):
        val = int(text, 16)
    else:
        val = int(text, 10)
    return -val if neg else val


def parse_hex_bytes(pattern: str) -> bytes:
    cleaned = re.sub(r"[\s,_-]+", "", pattern.strip())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) % 2 != 0:
        raise ValueError(f"Hex byte string must have even length: '{pattern}'")
    return bytes.fromhex(cleaned)


def encode_value(value: Any, value_type: str) -> bytes:
    norm = normalize_type(value_type)
    spec = VALUE_TYPES[norm]
    if spec.is_string:
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        text = str(value)
        if norm == "string_ascii":
            return text.encode("ascii", errors="strict")
        if norm == "string_utf8":
            return text.encode("utf-8")
        if norm == "string_utf16":
            return text.encode("utf-16-le")
    if spec.is_bytes:
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        return parse_hex_bytes(str(value))
    assert spec.fmt is not None
    num = parse_number(value, spec)
    if spec.is_float:
        return struct.pack(spec.fmt, float(num))
    return struct.pack(spec.fmt, int(num))


def decode_value(raw: bytes, value_type: str) -> Any:
    norm = normalize_type(value_type)
    spec = VALUE_TYPES[norm]
    if spec.is_string:
        if norm == "string_ascii":
            clipped = raw.split(b"\x00", 1)[0]
            return clipped.decode("ascii", errors="replace")
        if norm == "string_utf8":
            clipped = raw.split(b"\x00", 1)[0]
            return clipped.decode("utf-8", errors="replace")
        if norm == "string_utf16":
            end = len(raw) - (len(raw) % 2)
            for i in range(0, end, 2):
                if raw[i : i + 2] == b"\x00\x00":
                    end = i
                    break
            return raw[:end].decode("utf-16-le", errors="replace")
    if spec.is_bytes:
        return raw.hex(" ").upper()
    assert spec.fmt is not None
    if len(raw) < spec.size:
        return None
    val = struct.unpack_from(spec.fmt, raw, 0)[0]
    if spec.is_float:
        if not math.isfinite(val):
            return str(val)
        return round(val, 6) if abs(val) < 1e9 and val != 0 else val
    return val


def decode_value_raw(raw: bytes, value_type: str) -> Any:
    """Decode numeric value without rounding (used for exact comparisons)."""
    norm = normalize_type(value_type)
    spec = VALUE_TYPES[norm]
    if spec.is_string or spec.is_bytes:
        return decode_value(raw, norm)
    assert spec.fmt is not None
    return struct.unpack_from(spec.fmt, raw, 0)[0]


def format_value_delta(prev_val: Any, curr_val: Any, value_type: str) -> Any:
    if prev_val is None or curr_val is None:
        return None
    if isinstance(prev_val, (int, float)) and isinstance(curr_val, (int, float)):
        if math.isfinite(prev_val) and math.isfinite(curr_val):
            diff = curr_val - prev_val
            return round(diff, 6) if isinstance(diff, float) else diff
    return None


def fmt_addr(addr: int, ptr_size: int = 8) -> str:
    width = 16 if ptr_size == 8 else 8
    # Keep display compact for typical user-mode addresses while preserving hex clarity.
    if ptr_size == 8 and addr <= 0xFFFFFFFFFFFF:
        return f"0x{addr:X}"
    return f"0x{addr:0{width}X}"


def compile_aob_pattern(pattern: str) -> Tuple[re.Pattern[bytes], int, Optional[bytes]]:
    """Compile a Cheat Engine AoB pattern into a bytes regex.

    Supports tokens like:
      "48 8B ?? 05 ? ?"  (full byte wildcard ?? or ?)
      "4? ?A"            (half-byte nibble wildcards)
      "488B05"           (contiguous hex without spaces)
    Returns (compiled_regex, pattern_byte_len, exact_bytes_or_None).
    """
    text = pattern.strip()
    if not text:
        raise ValueError("Empty AoB pattern")

    # Split on whitespace/commas if present; then split any even-length multi-byte token (e.g. "DEAD BEEF").
    if re.search(r"[\s,]", text):
        raw_tokens = [t for t in re.split(r"[\s,]+", text) if t]
    else:
        raw_tokens = [text]

    tokens: list[str] = []
    for rt in raw_tokens:
        cleaned = rt[2:] if rt.upper().startswith("0X") and len(rt) > 2 else rt
        if len(cleaned) <= 2:
            tokens.append(cleaned)
        elif len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f?*]+", cleaned):
            tokens.extend(cleaned[i : i + 2] for i in range(0, len(cleaned), 2))
        else:
            raise ValueError(f"Invalid AoB token '{rt}' in pattern '{pattern}'")

    regex_parts: list[bytes] = []
    exact_bytes = bytearray()
    all_exact = True

    for tok in tokens:
        t = tok.upper()
        if t.startswith("0X") and len(t) > 2:
            t = t[2:]
        if t in ("?", "??", "**", "*"):
            regex_parts.append(b".")
            all_exact = False
            continue
        if len(t) == 1 and re.fullmatch(r"[0-9A-F]", t):
            t = "0" + t
        if len(t) != 2:
            raise ValueError(f"Invalid AoB token '{tok}' in pattern '{pattern}'")

        hi, lo = t[0], t[1]
        if hi in "0123456789ABCDEF" and lo in "0123456789ABCDEF":
            bval = int(t, 16)
            exact_bytes.append(bval)
            regex_parts.append(re.escape(bytes([bval])))
        elif hi in "?*" and lo in "?*":
            regex_parts.append(b".")
            all_exact = False
        elif hi in "0123456789ABCDEF" and lo in "?*":
            h = int(hi, 16) << 4
            cls = bytes(range(h, h + 16))
            regex_parts.append(b"[" + re.escape(cls) + b"]")
            all_exact = False
        elif hi in "?*" and lo in "0123456789ABCDEF":
            l = int(lo, 16)
            cls = bytes((h << 4) | l for h in range(16))
            regex_parts.append(b"[" + re.escape(cls) + b"]")
            all_exact = False
        else:
            raise ValueError(f"Invalid AoB token '{tok}' in pattern '{pattern}'")

    pat = re.compile(b"".join(regex_parts), re.DOTALL)
    return pat, len(tokens), (bytes(exact_bytes) if all_exact else None)


def parse_pointer_expression(expr: str) -> Tuple[str, list[int]]:
    """Parse an address or pointer chain expression.

    Supported forms:
      "0x7FF612340000"         -> ("0x7FF612340000", [])
      "game.exe+0x12A40"       -> ("game.exe+0x12A40", [])
      "game.exe+0x12A40->0x10->+0x48" -> ("game.exe+0x12A40", [0x10, 0x48])
      "[[game.exe+0x12A40]+0x10]+0x48" -> ("game.exe+0x12A40", [0x10, 0x48])
    """
    s = expr.strip()
    if not s:
        raise ValueError("Empty address expression")

    if "->" in s:
        parts = [p.strip() for p in s.split("->") if p.strip()]
        base = parts[0]
        offsets: list[int] = []
        for p in parts[1:]:
            offsets.append(parse_int_auto(p))
        return base, offsets

    if s.startswith("[") and "]" in s:
        offsets_bracket: list[int] = []
        # Peel outer [inner]+off layers from right to left.
        cur = s
        while cur.startswith("["):
            depth = 0
            close_idx = -1
            for i, ch in enumerate(cur):
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        close_idx = i
                        break
            if close_idx == -1:
                raise ValueError(f"Unmatched '[' in pointer expression: '{expr}'")
            inner = cur[1:close_idx].strip()
            tail = cur[close_idx + 1 :].strip()
            if tail:
                offsets_bracket.append(parse_int_auto(tail))
            else:
                offsets_bracket.append(0)
            cur = inner
        offsets_bracket.reverse()
        return cur, offsets_bracket

    return s, []


def decode_numeric_summary(raw: bytes, ptr_size: int = 8) -> dict[str, Any]:
    """Decode common numeric interpretations at the start of raw bytes."""
    out: dict[str, Any] = {}
    if len(raw) >= 1:
        out["u8"] = raw[0]
    if len(raw) >= 2:
        out["i16"] = struct.unpack_from("<h", raw, 0)[0]
    if len(raw) >= 4:
        out["i32"] = struct.unpack_from("<i", raw, 0)[0]
        out["u32"] = struct.unpack_from("<I", raw, 0)[0]
        f32 = struct.unpack_from("<f", raw, 0)[0]
        if math.isfinite(f32):
            out["float"] = round(f32, 4) if abs(f32) < 1e7 else f32
    if len(raw) >= 8:
        out["i64"] = struct.unpack_from("<q", raw, 0)[0]
        f64 = struct.unpack_from("<d", raw, 0)[0]
        if math.isfinite(f64):
            out["double"] = round(f64, 4) if abs(f64) < 1e9 else f64
    if len(raw) >= ptr_size:
        ptr = struct.unpack_from("<Q" if ptr_size == 8 else "<I", raw, 0)[0]
        out["ptr"] = fmt_addr(ptr, ptr_size)
    return out


def bytes_to_ascii_preview(raw: bytes, max_len: int = 32) -> str:
    chunk = raw[:max_len]
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
