#!/usr/bin/env python3
r"""
pypatch - tool patch modern untuk format .pypatch v1 dan v2.

Format .pypatch v1 (tetap didukung penuh):
  # pypatch v1                  <- header wajib di baris pertama
  --- path/lama
  +++ path/baru
  [new file | delete file]      <- opsional, penanda mode
  n- teks                      <- hapus baris ke-n yang isinya persis "teks"
  n--                          <- hapus baris ke-n yang kosong (0 karakter)
  n+ teks                      <- sisip "teks" SETELAH baris ke-n
  n+                           <- sisip baris kosong SETELAH baris ke-n
  # komentar                    <- diabaikan

Format .pypatch v2:
  # pypatch v2                  <- header wajib di baris pertama
  --- path
  +++ path
  [new file | delete file]      <- opsional, penanda mode
  [replace N]                  <- ganti baris N.. dengan pasangan '-' dan '+'
  - baris lama
  + baris baru
  [insert-after N]             <- sisipkan baris '+' setelah baris N (N=0: awal)
  + baris sisipan
  [insert-before N]            <- sisipkan baris '+' sebelum baris N
  + baris sisipan
  [delete N]                   <- hapus tepat satu baris N
  - baris lama

Aturan umum:
  - Nomor baris mengacu ke file ASLI (static), bukan hasil perubahan sebelumnya.
  - Verifikasi teks strict: teks '-' harus cocok persis; kalau tidak -> error.
  - Beberapa '+' pada anchor sama: urut sesuai kemunculan di patch.
  - Path langsung, tanpa prefiks a/ b/; rename (--- != +++) ditolak.
  - Blok file ganda, marker mode ganda, dan operasi duplikat ditolak.
  - Satu baris hanya boleh dihapus satu kali.
  - `delete file` dengan operasi '-' harus mencakup semua baris 1..N;
    tanpa operasi, seluruh isi file dihapus.
  - File baru tidak boleh menimpa file yang sudah ada.
  - Path harus relatif, berada di dalam direktori target, tanpa `..`, absolut,
    drive letter, UNC, symlink, atau alternate data stream.
  - Encoding file (UTF-8/UTF-8 BOM/UTF-16 BOM), gaya newline (LF/CRLF), dan
    ada/tidaknya newline di akhir file dipertahankan.
  - Apply bersifat all-or-nothing: seluruh blok divalidasi sebelum ada
    perubahan; kegagalan saat menulis memicu rollback otomatis.

Payload, TAB, dan escape:
  - Pada v1, bentuk `n- teks`/`n+ teks` memakai satu spasi pemisah.
  - TAB native dapat langsung ditulis setelah penanda v1 (`n-<TAB>teks`) atau
    setelah penanda v2 (`-<TAB>teks`); TAB dan spasi berikutnya adalah bagian
    payload dan tidak dibuang.
  - Escape TAB juga diterima: `\T` / `\T1` = satu TAB, `\T2` = dua TAB,
    `\T3` = tiga TAB, `\T{n}` = n TAB. `\e` adalah escape umum: `\e\t` TAB,
    `\e\s` spasi, `\e\\` backslash. Spasi pemisah tunggal sebelum `\T`/`\e`
    diperbolehkan dan bukan bagian payload.
  - Jumlah TAB hasil escape per baris payload dibatasi
    `MAX_TAB_ESCAPE_COUNT` (256). Nilai negatif, malformed, atau melebihi
    batas ditolak dengan `PatchSyntaxError` sebelum alokasi.
  - Payload yang dimulai `\e` atau `\T` selalu ditafsirkan sebagai escape;
    untuk teks literal yang dimulai backslash gunakan `\e\\...`, mis.
    `\e\\T...` untuk teks literal `\T...`. Batas jumlah TAB berlaku sama untuk
    escape `\T` maupun `\e\t`.
  - Generator (`--custpatch`) selalu memilih encoding yang tidak ambigu dan
    mempertahankan whitespace/TAB persis.

Keamanan dan batas sumber daya:
  - Rollback memulihkan file yang dihapus dengan create atomik no-clobber dan
    file dimodifikasi dengan write atomik + mode asli; target eksternal yang
    muncul tidak ditimpa/dihapus dan symlink tidak diikuti.
  - File baru mengikuti umask proses (0666 & ~umask) tanpa memanggil
    `os.umask()` global; file lama mempertahankan mode dan restore backup
    memakai mode eksplisit.
  - Impor ZIP dibatasi jumlah entri (`MAX_BACKUP_IMPORT_ENTRIES`), ukuran file
    arsip, manifest, per-file, dan total hasil dekompresi
    (`MAX_BACKUP_IMPORT_*_BYTES`). Metadata divalidasi sebelum ekstraksi dan
    byte aktual dihitung saat streaming ke file sementara.
  - Di POSIX, komponen parent ditelusuri descriptor-relative dari root
    tepercaya dengan `dir_fd` + `O_DIRECTORY|O_NOFOLLOW`; operasi file
    dilakukan relatif terhadap descriptor tersebut. Fallback non-dirfd
    (termasuk Windows) tetap memvalidasi path/lstat tetapi tidak memberi
    perlindungan penuh terhadap race ancestor.

Backup dan undo:
  - Apply membuat `.pypatch-backup/backup_NNN/` berisi `manifest.json` dan
    `original_files/` (portabel; tidak bergantung direktori temp sistem).
    Direktori dapat diubah lewat `--backup-dir` atau `PYPATCH_BACKUP_DIR`.
  - ID backup unik dan tidak pernah ditimpa; manifest mencatat SHA-256,
    ukuran, mode, path asli, target, patch, dan metadata undo.
  - `undo [<path|ID|latest>] [--dry-run] [--force] [--cleanup]` memverifikasi
    integritas dan konflik sebelum memulihkan; backup tidak dihapus otomatis.
  - `backup list|info|verify|remove|export|import` mengelola backup; tanpa
    argumen di TTY membuka menu interaktif, di non-TTY mencetak panduan.
  - `reverse` membalik patch v1/v2; `info` merangkum format, target, operasi,
    penggunaan TAB, dan karakter whitespace (stabil dengan `--json`).

Jalankan `pypatch <perintah> -h` untuk bantuan per perintah.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile
from collections.abc import Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

__version__ = "2.0.2"
VERSION_HEADER_V1 = "# pypatch v1"
VERSION_HEADER_V2 = "# pypatch v2"
VERSION_HEADER = VERSION_HEADER_V1

BACKUP_MARKER = "manifest.json"
LEGACY_BACKUP_MARKER = ".pypatch_backup"
BACKUP_DIR_NAME = ".pypatch-backup"
BACKUP_ORIGINALS_DIR = "original_files"
BACKUP_FORMAT = "pypatch-backup"
BACKUP_VERSION = 3
# Batas manifest untuk mencegah konsumsi memori berlebihan dari input tak
# tepercaya. Manifest normal berukuran beberapa KiB; 16 MiB jauh di atasnya.
MAX_BACKUP_MANIFEST_BYTES = 16 * 1024 * 1024
# Batas konversi escape TAB per baris payload. Escape ``\T{n}`` tidak boleh
# mengalokasikan string TAB tanpa batas dari patch tak tepercaya.
MAX_TAB_ESCAPE_COUNT = 256
# Batas impor ZIP backup: jumlah entri, ukuran manifest, ukuran satu file,
# total ukuran hasil dekompresi, dan ukuran file arsip di disk. Semua batas
# divalidasi sebelum ekstraksi dan jumlah byte aktual dihitung saat streaming.
MAX_BACKUP_IMPORT_ENTRIES = 10_000
MAX_BACKUP_IMPORT_MANIFEST_BYTES = MAX_BACKUP_MANIFEST_BYTES
MAX_BACKUP_IMPORT_FILE_BYTES = 64 * 1024 * 1024
MAX_BACKUP_IMPORT_TOTAL_BYTES = 256 * 1024 * 1024
MAX_BACKUP_IMPORT_ARCHIVE_BYTES = 256 * 1024 * 1024
_ZIP_CHUNK_SIZE = 64 * 1024
# Mode dasar file baru; umask proses diterapkan oleh kernel saat pembuatan
# file (hasil normal 0666 & ~umask) tanpa memanggil os.umask().
_DEFAULT_CREATE_MODE = 0o666
# Read-only primary descriptor untuk satu operasi high-level. Dipakai agar
# helper atomic yang signature-nya dipertahankan kompatibel tetap tahu root
# tepercaya untuk walk descriptor-relative di POSIX.
_ACTIVE_TRUSTED_ROOT: ContextVar[Path | None] = ContextVar(
    "pypatch_active_trusted_root", default=None
)


@contextmanager
def _trusted_root_scope(root: Path):
    token = _ACTIVE_TRUSTED_ROOT.set(Path(root))
    try:
        yield
    finally:
        _ACTIVE_TRUSTED_ROOT.reset(token)

# ---------------------------------------------------------------------------
# Error terstruktur
# ---------------------------------------------------------------------------

class PyPatchError(Exception):
    """Kesalahan operasional yang aman ditampilkan ke pengguna."""

    exit_code = 1

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class PatchSyntaxError(PyPatchError):
    """Format patch tidak valid (exit code 2)."""

    exit_code = 2


class PatchFileError(PyPatchError):
    """File patch tidak bisa dibaca (exit code 1)."""

    exit_code = 1


class PatchApplyError(PyPatchError):
    """Blok patch tidak bisa diterapkan dengan aman."""


class PlanError(PyPatchError):
    """Satu atau lebih blok gagal divalidasi."""

    def __init__(self, errors: list[tuple[str, str]]):
        self.errors = errors
        super().__init__("\n".join(f"{p}: {m}" for p, m in errors))


class BackupError(PyPatchError):
    """Manifest/berkas backup tidak valid atau tidak lengkap."""


class ConversionError(PyPatchError):
    """Patch tidak dapat dikonversi dengan aman."""


# ---------------------------------------------------------------------------
# Warna (ANSI manual, mati kalau bukan tty atau NO_COLOR)
# ---------------------------------------------------------------------------

class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"


def _use_color(stream: object) -> bool:
    if "NO_COLOR" in os.environ:
        return False
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty and isatty())
    except (OSError, ValueError):
        return False


def c(text: str, color: str, stream: object | None = None) -> str:
    target = sys.stdout if stream is None else stream
    if not _use_color(target):
        return text
    return f"{color}{text}{C.RESET}"


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Op:
    line_no: int
    kind: str          # "del" | "del_blank" | "add" | "add_blank"
    text: str = ""


@dataclass(frozen=True)
class V2Op:
    kind: str               # "replace" | "insert_after" | "insert_before" | "delete"
    line_no: int
    old: tuple[str, ...] = ()
    new: tuple[str, ...] = ()


@dataclass
class FileBlock:
    old_path: str
    new_path: str
    mode: str = "modify"   # "modify" | "new" | "delete"
    ops: list[Op] = field(default_factory=list)
    v2_ops: list[V2Op] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.new_path if self.mode != "delete" else self.old_path

    @property
    def adds(self) -> int:
        return sum(1 for o in self.ops if o.kind in ("add", "add_blank"))

    @property
    def dels(self) -> int:
        return sum(1 for o in self.ops if o.kind in ("del", "del_blank"))


@dataclass
class PyPatch:
    blocks: list[FileBlock] = field(default_factory=list)
    raw: str = ""
    version: int = 1


# ---------------------------------------------------------------------------
# Path yang aman
# ---------------------------------------------------------------------------

_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *{f"COM{i}" for i in range(1, 10)},
    *{f"LPT{i}" for i in range(1, 10)},
}


def normalize_patch_path(raw: str, *, label: str = "path") -> str:
    """Validasi dan normalisasi path relatif POSIX.

    Menolak path absolut, traversal, drive letter, UNC, ADS, nama perangkat
    Windows, dan karakter kontrol. Backslash dinormalisasi menjadi '/'.
    """
    if not isinstance(raw, str):
        raise PatchSyntaxError(f"{label}: path harus berupa teks")
    text = raw
    if not text.strip():
        raise PatchSyntaxError(f"{label}: path kosong")
    if text != text.strip():
        raise PatchSyntaxError(f"{label}: path tidak boleh berawalan/berakhiran spasi")
    if "\x00" in text:
        raise PatchSyntaxError(f"{label}: path mengandung NUL")
    if any(ord(ch) < 32 for ch in text):
        raise PatchSyntaxError(f"{label}: path mengandung karakter kontrol")

    text = text.replace("\\", "/")
    if text.startswith("//"):
        raise PatchSyntaxError(f"{label}: path UNC tidak diizinkan: {raw!r}")
    if re.match(r"^[A-Za-z]:", text):
        raise PatchSyntaxError(f"{label}: drive letter tidak diizinkan: {raw!r}")
    if text.startswith("/"):
        raise PatchSyntaxError(f"{label}: path absolut tidak diizinkan: {raw!r}")

    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise PatchSyntaxError(f"{label}: path traversal tidak diizinkan: {raw!r}")
        if ":" in part:
            raise PatchSyntaxError(f"{label}: alternate data stream tidak diizinkan: {raw!r}")
        if part.endswith((" ", ".")):
            raise PatchSyntaxError(f"{label}: komponen path berakhir spasi/titik: {raw!r}")
        stem = part.split(".")[0].upper()
        if stem in _WINDOWS_RESERVED:
            raise PatchSyntaxError(f"{label}: nama perangkat Windows tidak diizinkan: {raw!r}")
        parts.append(part)

    if not parts:
        raise PatchSyntaxError(f"{label}: path tidak menunjuk file: {raw!r}")
    return "/".join(parts)


def _is_within(path: Path, root: Path) -> bool:
    try:
        a = os.path.normcase(os.path.abspath(str(path)))
        b = os.path.normcase(os.path.abspath(str(root)))
        return os.path.commonpath([a, b]) == b
    except (ValueError, OSError):
        return False


def _same_path(a: Path, b: Path) -> bool:
    return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


def _path_key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _is_parent_path(parent: Path, child: Path) -> bool:
    p = os.path.normcase(os.path.abspath(str(parent)))
    ch = os.path.normcase(os.path.abspath(str(child)))
    return ch.startswith(p + os.sep)


def _symlink_component(base: Path, rel: str) -> str | None:
    """Kembalikan komponen symlink pertama pada base/rel, atau None.

    Memeriksa setiap komponen dengan lstat sehingga symlink perantara tidak
    lolos hanya karena resolve() kebetulan masih berada di dalam base.
    Komponen yang belum ada dianggap aman (tidak ada symlink saat diperiksa).
    """
    current = base
    for part in rel.split("/"):
        current = current / part
        try:
            st = current.lstat()
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            try:
                return current.relative_to(base).as_posix()
            except ValueError:
                return str(current)
    return None


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

RE_OLD = re.compile(r"^[ \t]*--- (.+)$")
RE_NEW = re.compile(r"^[ \t]*\+\+\+ (.+)$")
RE_DEL_BLANK = re.compile(r"^[ \t]*(\d+)--[ \t]*$")
RE_DEL = re.compile(r"^[ \t]*(\d+)-(?: (.*)|(\t.*)|(\\e.*)|(\\T.*))$")
RE_ADD = re.compile(r"^[ \t]*(\d+)\+(?: (.*)|(\t.*)|(\\e.*)|(\\T.*))$")
RE_ADD_BLANK = re.compile(r"^[ \t]*(\d+)\+[ \t]*$")
RE_V2_DIRECTIVE = re.compile(
    r"^[ \t]*\[\s*(replace|insert-after|insert-before|delete)\s+(\d+)\s*\][ \t]*$",
    re.IGNORECASE,
)
RE_V2_OP = re.compile(
    r"^[ \t]*([-+])(?: (.*)|(\t.*)|(\\e.*)|(\\T.*))?$"
)


def _line_no(raw: str, idx: int, line: str) -> int:
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise PatchSyntaxError(f"Baris {idx}: nomor baris tidak valid: {line!r}") from exc


def _parse_tab_count(raw: str, idx: int, line: str) -> int:
    """Parse jumlah TAB non-negatif yang dibatasi ``MAX_TAB_ESCAPE_COUNT``."""
    if raw.startswith("-"):
        raise PatchSyntaxError(
            f"Baris {idx}: jumlah TAB escape tidak boleh negatif: {line!r}"
        )
    if not raw or not raw.isascii() or not raw.isdigit():
        raise PatchSyntaxError(
            f"Baris {idx}: jumlah TAB escape tidak valid: {line!r}"
        )
    # Bandingkan panjang digit setelah membuang nol di depan agar string
    # raksasa tidak pernah dikonversi menjadi int besar atau memicu batas
    # panjang int Python.
    digits = raw.lstrip("0") or "0"
    max_text = str(MAX_TAB_ESCAPE_COUNT)
    if len(digits) > len(max_text) or (
        len(digits) == len(max_text) and digits > max_text
    ):
        raise PatchSyntaxError(
            f"Baris {idx}: jumlah TAB escape melebihi batas "
            f"{MAX_TAB_ESCAPE_COUNT}: {line!r}"
        )
    try:
        count = int(digits, 10)
    except (TypeError, ValueError) as exc:
        raise PatchSyntaxError(
            f"Baris {idx}: jumlah TAB escape tidak valid: {line!r}"
        ) from exc
    if count > MAX_TAB_ESCAPE_COUNT:
        raise PatchSyntaxError(
            f"Baris {idx}: jumlah TAB escape melebihi batas "
            f"{MAX_TAB_ESCAPE_COUNT}: {line!r}"
        )
    return count


def _consume_tab_count(raw: str, idx: int, line: str, budget: list[int]) -> int:
    count = _parse_tab_count(raw, idx, line)
    total = budget[0] + count
    if total > MAX_TAB_ESCAPE_COUNT:
        raise PatchSyntaxError(
            f"Baris {idx}: total TAB hasil escape melebihi batas "
            f"{MAX_TAB_ESCAPE_COUNT}: {line!r}"
        )
    budget[0] = total
    return count


def _consume_t_tab_sequence(
    text: str, pos: int, idx: int, line: str, budget: list[int]
) -> tuple[int, int]:
    """Parse ``\\T[n]`` / ``\\T{n}`` mulai dari indeks setelah huruf T.

    Mengembalikan ``(jumlah_tab, posisi_berikutnya)`` dan menolak nilai
    negatif, malformed, atau melebihi batas sebelum alokasi string.
    """
    if pos < len(text) and text[pos] == "{":
        end = text.find("}", pos + 1)
        if end < 0:
            raise PatchSyntaxError(
                f"Baris {idx}: escape payload tidak valid: {line!r}"
            )
        raw = text[pos + 1:end]
        count = _consume_tab_count(raw, idx, line, budget)
        return count, end + 1
    if pos < len(text) and text[pos] in "+-":
        if text[pos] == "-":
            raise PatchSyntaxError(
                f"Baris {idx}: jumlah TAB escape tidak boleh negatif: {line!r}"
            )
        raise PatchSyntaxError(
            f"Baris {idx}: jumlah TAB escape tidak valid: {line!r}"
        )
    if pos < len(text) and text[pos].isascii() and text[pos].isdigit():
        start = pos
        pos += 1
        while pos < len(text) and text[pos].isascii() and text[pos].isdigit():
            pos += 1
        count = _consume_tab_count(text[start:pos], idx, line, budget)
        return count, pos
    return _consume_tab_count("1", idx, line, budget), pos


def _decode_tab_escapes(
    escaped: str,
    idx: int,
    line: str,
    budget: list[int] | None = None,
) -> str:
    """Decode escape payload ``\\T...``.

    ``\\T`` = satu TAB, ``\\T3`` = tiga TAB, ``\\T{3}`` = tiga TAB, dan
    ``\\\\`` = backslash. ``\\s``/``\\t`` juga diterima agar konsisten dengan
    payload ``\\e``. Total TAB hasil escape per baris dibatasi
    ``MAX_TAB_ESCAPE_COUNT``.
    """
    if budget is None:
        budget = [0]
    out: list[str] = []
    pos = 0
    while pos < len(escaped):
        char = escaped[pos]
        if char != "\\":
            out.append(char)
            pos += 1
            continue
        pos += 1
        if pos >= len(escaped):
            raise PatchSyntaxError(f"Baris {idx}: escape payload tidak valid: {line!r}")
        nxt = escaped[pos]
        if nxt == "\\":
            out.append("\\")
            pos += 1
        elif nxt == "s":
            out.append(" ")
            pos += 1
        elif nxt == "t":
            count = _consume_tab_count("1", idx, line, budget)
            out.append("\t" * count)
            pos += 1
        elif nxt == "T":
            count, pos = _consume_t_tab_sequence(
                escaped, pos + 1, idx, line, budget
            )
            out.append("\t" * count)
        elif nxt.isascii() and nxt.isdigit():
            start = pos
            pos += 1
            while pos < len(escaped) and escaped[pos].isascii() and escaped[pos].isdigit():
                pos += 1
            count = _consume_tab_count(escaped[start:pos], idx, line, budget)
            out.append("\t" * count)
        else:
            raise PatchSyntaxError(f"Baris {idx}: escape payload tidak valid: {line!r}")
    return "".join(out)


def _decode_operation_payload(payload: str, idx: int, line: str) -> str:
    if payload.startswith("\\e"):
        escaped = payload[2:]
        budget = [0]
        out: list[str] = []
        pos = 0
        while pos < len(escaped):
            char = escaped[pos]
            if char != "\\":
                out.append(char)
                pos += 1
                continue
            pos += 1
            if pos >= len(escaped) or escaped[pos] not in "st\\":
                raise PatchSyntaxError(
                    f"Baris {idx}: escape payload tidak valid: {line!r}"
                )
            code = escaped[pos]
            if code == "s":
                out.append(" ")
            elif code == "t":
                count = _consume_tab_count("1", idx, line, budget)
                out.append("\t" * count)
            else:
                out.append("\\")
            pos += 1
        return "".join(out)
    if payload.startswith("\\T"):
        budget = [0]
        count, pos = _consume_t_tab_sequence(payload, 2, idx, line, budget)
        prefix = "\t" * count
        return prefix + _decode_tab_escapes(payload[pos:], idx, line, budget)
    return payload


def _encode_operation_payload(text: str) -> str:
    """Encode only ambiguous leading whitespace/backslashes for patch syntax."""
    if text.startswith("\t"):
        return text
    if text.startswith((" ", "\\")):
        return "\\e" + text.replace("\\", "\\\\").replace(" ", "\\s")
    return " " + text


def _new_op(line_no: int, text: str, *, add: bool) -> Op:
    if add:
        return Op(line_no, "add" if text else "add_blank", text)
    return Op(line_no, "del" if text else "del_blank", text)


def _validate_parsed_patch(patch: PyPatch) -> None:
    for block in patch.blocks:
        if block.mode == "new" and block.dels:
            raise PatchSyntaxError(f"{block.path}: file baru hanya boleh berisi operasi '+'")
        if block.mode == "delete" and block.adds:
            raise PatchSyntaxError(f"{block.path}: file yang dihapus hanya boleh berisi operasi '-'")
        if block.mode == "modify" and block.old_path != block.new_path:
            raise PatchSyntaxError(
                f"{block.path}: rename (path lama != path baru) tidak didukung"
            )

    seen_paths: set[str] = set()
    for block in patch.blocks:
        if block.path in seen_paths:
            raise PatchSyntaxError(f"Blok file ganda: {block.path}")
        seen_paths.add(block.path)

        seen_lines: set[int] = set()
        for op in block.ops:
            if op.kind in ("del", "del_blank"):
                if op.line_no in seen_lines:
                    raise PatchSyntaxError(
                        f"{block.path}: baris {op.line_no} dihapus lebih dari sekali"
                    )
                seen_lines.add(op.line_no)


def _parse_v1_body(lines: list[str], text: str, patch: PyPatch) -> PyPatch:
    current: FileBlock | None = None
    pending_old: str | None = None

    for idx, raw_line in enumerate(lines[1:], start=2):
        line = raw_line.removesuffix("\r")
        stripped = line.strip()

        if not stripped or line.lstrip(" \t").startswith("#"):
            continue

        m = RE_OLD.match(line)
        if m:
            if pending_old is not None:
                raise PatchSyntaxError(f"Baris {idx}: '---' ganda sebelum '+++'")
            pending_old = normalize_patch_path(m.group(1), label=f"Baris {idx} (---)")
            current = None
            continue

        m = RE_NEW.match(line)
        if m:
            if pending_old is None:
                raise PatchSyntaxError(f"Baris {idx}: '+++' tanpa '---'")
            new_path = normalize_patch_path(m.group(1), label=f"Baris {idx} (+++)")
            current = FileBlock(old_path=pending_old, new_path=new_path)
            patch.blocks.append(current)
            pending_old = None
            continue

        if current is None:
            raise PatchSyntaxError(f"Baris {idx}: operasi di luar blok file: {line!r}")

        if stripped in ("new file", "delete file"):
            new_mode = "new" if stripped == "new file" else "delete"
            if current.ops:
                raise PatchSyntaxError(
                    f"Baris {idx}: penanda mode harus sebelum operasi"
                )
            if current.mode != "modify":
                raise PatchSyntaxError(f"Baris {idx}: penanda mode ganda")
            current.mode = new_mode
            continue

        m = RE_DEL_BLANK.match(line)
        if m:
            current.ops.append(Op(_line_no(m.group(1), idx, line), "del_blank"))
            continue

        m = RE_DEL.match(line)
        if m:
            payload = next(group for group in m.groups()[1:] if group is not None)
            payload = _decode_operation_payload(payload, idx, line)
            current.ops.append(Op(_line_no(m.group(1), idx, line), "del", payload))
            continue

        m = RE_ADD.match(line)
        if m:
            payload = next(group for group in m.groups()[1:] if group is not None)
            payload = _decode_operation_payload(payload, idx, line)
            current.ops.append(Op(_line_no(m.group(1), idx, line), "add", payload))
            continue

        m = RE_ADD_BLANK.match(line)
        if m:
            current.ops.append(Op(_line_no(m.group(1), idx, line), "add_blank"))
            continue

        raise PatchSyntaxError(f"Baris {idx}: tidak dikenali: {line!r}")

    if pending_old is not None:
        raise PatchSyntaxError("Header '---' tanpa pasangan '+++'")

    _validate_parsed_patch(patch)
    return patch


def _parse_v2_body(lines: list[str], text: str, patch: PyPatch) -> PyPatch:
    current: FileBlock | None = None
    pending_old: str | None = None
    builder: dict[str, object] | None = None

    def flush_builder() -> None:
        nonlocal builder
        if builder is None:
            return
        assert current is not None
        kind = str(builder["kind"])
        line_no = int(builder["line_no"])
        old = list(builder["old"])
        new = list(builder["new"])
        idx = int(builder["idx"])
        line = str(builder["line"])
        if kind == "replace":
            if not old:
                raise PatchSyntaxError(
                    f"Baris {idx}: [replace] membutuhkan minimal satu baris '-'"
                )
            for offset, value in enumerate(old):
                current.ops.append(_new_op(line_no + offset, value, add=False))
            for value in new:
                current.ops.append(_new_op(line_no - 1, value, add=True))
            current.v2_ops.append(
                V2Op("replace", line_no, tuple(old), tuple(new))
            )
        elif kind == "insert-after":
            if not new:
                raise PatchSyntaxError(
                    f"Baris {idx}: [insert-after] membutuhkan baris '+'"
                )
            for value in new:
                current.ops.append(_new_op(line_no, value, add=True))
            current.v2_ops.append(V2Op("insert_after", line_no, (), tuple(new)))
        elif kind == "insert-before":
            if not new:
                raise PatchSyntaxError(
                    f"Baris {idx}: [insert-before] membutuhkan baris '+'"
                )
            for value in new:
                current.ops.append(_new_op(line_no - 1, value, add=True))
            current.v2_ops.append(V2Op("insert_before", line_no, (), tuple(new)))
        elif kind == "delete":
            if len(old) != 1:
                raise PatchSyntaxError(
                    f"Baris {idx}: [delete] membutuhkan tepat satu baris '-'"
                )
            current.ops.append(_new_op(line_no, old[0], add=False))
            current.v2_ops.append(V2Op("delete", line_no, tuple(old), ()))
        else:
            raise PatchSyntaxError(f"Baris {idx}: direktif tidak dikenal: {line!r}")
        builder = None

    for idx, raw_line in enumerate(lines[1:], start=2):
        line = raw_line.removesuffix("\r")
        stripped = line.strip()

        if not stripped or line.lstrip(" \t").startswith("#"):
            continue

        m = RE_OLD.match(line)
        if m:
            flush_builder()
            if pending_old is not None:
                raise PatchSyntaxError(f"Baris {idx}: '---' ganda sebelum '+++'")
            pending_old = normalize_patch_path(m.group(1), label=f"Baris {idx} (---)")
            current = None
            continue

        m = RE_NEW.match(line)
        if m:
            flush_builder()
            if pending_old is None:
                raise PatchSyntaxError(f"Baris {idx}: '+++' tanpa '---'")
            new_path = normalize_patch_path(m.group(1), label=f"Baris {idx} (+++)")
            current = FileBlock(old_path=pending_old, new_path=new_path)
            patch.blocks.append(current)
            pending_old = None
            continue

        if current is None:
            raise PatchSyntaxError(f"Baris {idx}: operasi di luar blok file: {line!r}")

        if stripped in ("new file", "delete file"):
            flush_builder()
            new_mode = "new" if stripped == "new file" else "delete"
            if current.ops or current.v2_ops:
                raise PatchSyntaxError(
                    f"Baris {idx}: penanda mode harus sebelum operasi"
                )
            if current.mode != "modify":
                raise PatchSyntaxError(f"Baris {idx}: penanda mode ganda")
            current.mode = new_mode
            continue

        m = RE_V2_DIRECTIVE.match(line)
        if m:
            flush_builder()
            if current.mode != "modify":
                raise PatchSyntaxError(
                    f"Baris {idx}: direktif v2 hanya untuk blok modify"
                )
            kind = m.group(1).lower()
            line_no = _line_no(m.group(2), idx, line)
            if line_no < 1 and kind != "insert-after":
                raise PatchSyntaxError(
                    f"Baris {idx}: nomor baris untuk [{kind}] minimal 1"
                )
            builder = {
                "kind": kind,
                "line_no": line_no,
                "old": [],
                "new": [],
                "state": "new" if kind in ("insert-after", "insert-before") else "old",
                "idx": idx,
                "line": line,
            }
            continue

        m = RE_V2_OP.match(line)
        if not m:
            raise PatchSyntaxError(f"Baris {idx}: tidak dikenali: {line!r}")

        sign = m.group(1)
        payload = next(
            (group for group in m.groups()[1:] if group is not None), ""
        )
        payload = _decode_operation_payload(payload, idx, line)

        if current.mode in ("new", "delete"):
            if builder is not None:
                raise PatchSyntaxError(
                    f"Baris {idx}: operasi tidak boleh berada di dalam direktif"
                )
            if current.mode == "new":
                if sign != "+":
                    raise PatchSyntaxError(
                        f"{current.path}: file baru hanya boleh berisi operasi '+'"
                    )
                line_no = current.adds + 1
                current.ops.append(_new_op(line_no, payload, add=True))
            else:
                if sign != "-":
                    raise PatchSyntaxError(
                        f"{current.path}: file yang dihapus hanya boleh berisi operasi '-'"
                    )
                line_no = current.dels + 1
                current.ops.append(_new_op(line_no, payload, add=False))
            continue

        if builder is None:
            raise PatchSyntaxError(
                f"Baris {idx}: operasi v2 harus berada di dalam direktif [replace|"
                "insert-after|insert-before|delete]"
            )
        state = str(builder["state"])
        if sign == "-":
            if state == "new":
                raise PatchSyntaxError(
                    f"Baris {idx}: baris '-' tidak boleh setelah '+' pada direktif ini"
                )
            builder["old"].append(payload)
        else:
            if builder["kind"] == "delete":
                raise PatchSyntaxError(
                    f"Baris {idx}: direktif [delete] hanya menerima satu baris '-'"
                )
            builder["state"] = "new"
            builder["new"].append(payload)

    flush_builder()
    if pending_old is not None:
        raise PatchSyntaxError("Header '---' tanpa pasangan '+++'")

    _validate_parsed_patch(patch)
    return patch


def parse(text: str) -> PyPatch:
    """Parse teks .pypatch v1 atau v2 menjadi model. Tidak menyentuh filesystem."""
    if not isinstance(text, str):
        raise PatchSyntaxError("Isi patch harus berupa teks.")
    text = text.removeprefix("\ufeff")
    if "\x00" in text:
        raise PatchSyntaxError("File patch mengandung NUL; patch biner tidak didukung.")

    lines = text.split("\n")
    if not lines or not lines[0].strip():
        raise PatchSyntaxError("File patch kosong.")
    header = lines[0].rstrip("\r").strip()
    if header == VERSION_HEADER_V1:
        return _parse_v1_body(lines, text, PyPatch(raw=text, version=1))
    if header == VERSION_HEADER_V2:
        return _parse_v2_body(lines, text, PyPatch(raw=text, version=2))
    unsupported = re.match(r"^#\s*pypatch\s+v(\d+)\s*$", header)
    if unsupported:
        raise PatchSyntaxError(
            f"Versi format .pypatch v{unsupported.group(1)} tidak didukung; "
            f"gunakan '{VERSION_HEADER_V1}' atau '{VERSION_HEADER_V2}'."
        )
    raise PatchSyntaxError(
        f"Header '{VERSION_HEADER_V1}' atau '{VERSION_HEADER_V2}' wajib di baris "
        f"pertama. Ditemukan: {lines[0].rstrip(chr(13))!r}"
    )
# ---------------------------------------------------------------------------
# Dokumen teks: encoding, newline, dan trailing newline dipertahankan
# ---------------------------------------------------------------------------

_NOEOL = "\x00"


@dataclass
class TextDocument:
    lines: list[str]
    endings: list[str]
    newline: str
    encoding: str
    bom: bytes


def _split_text_lines(text: str) -> tuple[list[str], list[str]]:
    """Pecah hanya pada '\\n'. Jangan gunakan str.splitlines(): fungsi itu
    memecah juga pada \\x0b, \\x0c, \\u2028, dan karakter Unicode lain."""
    lines: list[str] = []
    endings: list[str] = []
    start = 0
    while True:
        idx = text.find("\n", start)
        if idx < 0:
            if start < len(text):
                lines.append(text[start:])
                endings.append("")
            break
        segment = text[start:idx]
        if segment.endswith("\r"):
            lines.append(segment[:-1])
            endings.append("\r\n")
        else:
            lines.append(segment)
            endings.append("\n")
        start = idx + 1
        if start >= len(text):
            break
    return lines, endings


def _detect_newline(endings: list[str]) -> str:
    crlf = sum(1 for e in endings if e == "\r\n")
    lf = sum(1 for e in endings if e == "\n")
    return "\r\n" if crlf > lf else "\n"


def decode_text_document(data: bytes, label: str) -> TextDocument:
    """Decode file teks dan simpan metadata encoding/BOM/newline."""
    encoding = "utf-8"
    bom = b""
    body = data

    if data.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8"
        bom = b"\xef\xbb\xbf"
        body = data[3:]
    elif data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        raise PatchFileError(f"{label}: UTF-32 tidak didukung (file dianggap biner)")
    elif data.startswith(b"\xff\xfe"):
        encoding = "utf-16-le"
        bom = b"\xff\xfe"
        body = data[2:]
    elif data.startswith(b"\xfe\xff"):
        encoding = "utf-16-be"
        bom = b"\xfe\xff"
        body = data[2:]
    elif b"\x00" in data:
        raise PatchFileError(
            f"{label}: file mengandung NUL; file biner tidak didukung"
        )

    try:
        text = body.decode(encoding)
    except UnicodeDecodeError as exc:
        raise PatchFileError(
            f"{label}: bukan teks {encoding} yang valid (kemungkinan file biner)"
        ) from exc

    if "\x00" in text:
        # Berlaku juga untuk UTF-16: karakter NUL bukan bagian dari teks yang
        # didukung dan akan bertabrakan dengan sentinel internal diff.
        raise PatchFileError(
            f"{label}: file mengandung karakter NUL; file biner tidak didukung"
        )

    lines, endings = _split_text_lines(text)
    return TextDocument(
        lines=lines,
        endings=endings,
        newline=_detect_newline(endings),
        encoding=encoding,
        bom=bom,
    )


def _encode_document(doc: TextDocument, lines: list[str], endings: list[str]) -> bytes:
    if len(lines) != len(endings):
        raise PatchApplyError(
            "Kesalahan internal: jumlah baris dan akhir baris tidak konsisten"
        )
    text = "".join(line + ending for line, ending in zip(lines, endings))
    return doc.bom + text.encode(doc.encoding)


def _empty_document() -> TextDocument:
    return TextDocument([], [], "\n", "utf-8", b"")


def _document_from_content(content: list[str]) -> TextDocument:
    return TextDocument(
        lines=list(content),
        endings=["\n"] * len(content),
        newline="\n",
        encoding="utf-8",
        bom=b"",
    )


# ---------------------------------------------------------------------------
# Engine patch
# ---------------------------------------------------------------------------

def _op_text(op: Op) -> str:
    if op.kind in ("del_blank", "add_blank"):
        return ""
    return op.text


def _validate_ops(ops: list[Op], total_lines: int, label: str) -> set[int]:
    deleted: set[int] = set()
    for op in ops:
        if op.kind not in ("del", "del_blank", "add", "add_blank"):
            raise PatchSyntaxError(f"{label}: jenis operasi tidak dikenal: {op.kind!r}")

        if op.kind in ("del", "del_blank"):
            if not 1 <= op.line_no <= total_lines:
                raise PatchApplyError(
                    f"{label}: baris {op.line_no} di luar jangkauan "
                    f"(file {total_lines} baris)"
                )
            if op.line_no in deleted:
                raise PatchApplyError(
                    f"{label}: baris {op.line_no} dihapus lebih dari sekali"
                )
            # Validasi teks dilakukan oleh _apply_ops_document.
            deleted.add(op.line_no)

        elif (
            op.kind in ("add", "add_blank")
            and (op.line_no < 0 or op.line_no > total_lines)
            and not (total_lines == 0 and op.line_no == 1)
        ):
            # Kompatibilitas: file kosong menerima 1+ sebagai posisi 0.
            raise PatchApplyError(
                f"{label}: baris {op.line_no} untuk '+' di luar jangkauan "
                f"(0..{total_lines})"
            )
    return deleted


def apply_ops_to_lines(lines: list[str], ops: list[Op], label: str) -> list[str]:
    """API kompatibilitas: terapkan operasi pada daftar baris tanpa metadata
    newline. Gunakan _apply_ops_document untuk operasi file sebenarnya."""
    doc = TextDocument(
        lines=list(lines),
        endings=["\n"] * len(lines),
        newline="\n",
        encoding="utf-8",
        bom=b"",
    )
    new_lines, _ = _apply_ops_document(doc, ops, label)
    return new_lines


def _apply_ops_document(
    doc: TextDocument, ops: list[Op], label: str
) -> tuple[list[str], list[str]]:
    """Terapkan operasi dengan Nomor Baris Statis.

    Semua verifikasi dilakukan terhadap isi asli. Hasil tidak bergantung
    pada urutan operasi selain urutan '+' pada nomor baris yang sama.
    """
    total = len(doc.lines)
    deleted = _validate_ops(ops, total, label)

    # Verifikasi teks '-' terhadap file asli + deteksi duplikasi.
    seen_del: set[int] = set()
    for op in ops:
        if op.kind not in ("del", "del_blank"):
            continue
        if op.line_no in seen_del:
            raise PatchApplyError(f"{label}: baris {op.line_no} dihapus lebih dari sekali")
        seen_del.add(op.line_no)
        actual = doc.lines[op.line_no - 1]
        expected = _op_text(op)
        if actual != expected:
            if op.kind == "del_blank":
                raise PatchApplyError(
                    f"{label}: verifikasi gagal di baris {op.line_no}\n"
                    f"  diharapkan: baris kosong\n"
                    f"  ditemukan : {actual!r}"
                )
            raise PatchApplyError(
                f"{label}: verifikasi gagal di baris {op.line_no}\n"
                f"  diharapkan: {expected!r}\n"
                f"  ditemukan : {actual!r}"
            )

    additions: dict[int, list[str]] = {}
    for op in ops:
        if op.kind not in ("add", "add_blank"):
            continue
        pos = op.line_no
        if total == 0 and pos == 1:
            pos = 0
        additions.setdefault(pos, []).append(_op_text(op))

    # Jika menyisipkan setelah baris terakhir yang tidak berakhir newline,
    # baris lama perlu newline, dan baris tambahan terakhir tidak berakhir
    # newline agar sifat "no trailing newline" tetap dipertahankan.
    eof_special = (
        total > 0
        and bool(additions.get(total))
        and doc.endings[-1] == ""
    )

    result_lines: list[str] = []
    result_endings: list[str] = []

    def push_additions(pos: int) -> None:
        items = additions.get(pos, [])
        for idx, text in enumerate(items):
            ending = doc.newline
            if eof_special and pos == total and idx == len(items) - 1:
                ending = ""
            result_lines.append(text)
            result_endings.append(ending)

    if 0 in additions:
        push_additions(0)

    for line_no in range(1, total + 1):
        if line_no not in deleted:
            ending = doc.endings[line_no - 1]
            if eof_special and line_no == total:
                # Akan ada baris setelah baris ini.
                ending = doc.newline
            result_lines.append(doc.lines[line_no - 1])
            result_endings.append(ending)
        if line_no in additions:
            push_additions(line_no)

    return result_lines, result_endings


def _build_new_file(ops: list[Op], label: str) -> list[str]:
    content: list[str] = []
    for op in ops:
        if op.kind == "add":
            text = op.text
        elif op.kind == "add_blank":
            text = ""
        else:
            raise PatchSyntaxError(f"{label}: file baru hanya boleh berisi operasi '+'")

        # Line number pada blok 'new file' adalah nomor urut baris hasil.
        # Nomor 0 hanya alias untuk baris pertama (semantik file kosong).
        expected = len(content) + 1
        if not (op.line_no == expected or (expected == 1 and op.line_no == 0)):
            raise PatchApplyError(
                f"{label}: posisi '+' {op.line_no} tidak valid untuk file baru; "
                f"gunakan nomor urut {expected}"
            )
        content.append(text)
    return content


def _validate_delete_coverage(block: FileBlock, total_lines: int) -> None:
    """Blok 'delete file' dengan operasi harus menjelaskan SEMUA baris file."""
    if not block.ops:
        return
    deleted = sorted(op.line_no for op in block.ops if op.kind in ("del", "del_blank"))
    expected = list(range(1, total_lines + 1))
    if deleted != expected:
        raise PatchApplyError(
            f"{block.path}: operasi '-' pada 'delete file' harus mencakup "
            f"semua baris 1..{total_lines}"
        )


def _apply_block_to_document(
    block: FileBlock, doc: TextDocument, label: str
) -> tuple[list[str], list[str]]:
    new_lines, new_endings = _apply_ops_document(doc, block.ops, label)
    # Direktif v2 [replace N] menambatkan baris '+'-nya pada N-1 (sebelum
    # baris lama N). Jika N adalah baris terakhir tanpa newline akhir dan
    # baris itu diganti, baris pengganti terakhir tetap harus mewarisi sifat
    # tanpa newline akhir seperti pada penggantian v1.
    if block.v2_ops and doc.lines and doc.endings[-1] == "" and new_endings:
        total = len(doc.lines)
        deleted = {
            op.line_no
            for op in block.ops
            if op.kind in ("del", "del_blank") and 1 <= op.line_no <= total
        }
        additions = [
            op.line_no for op in block.ops if op.kind in ("add", "add_blank")
        ]
        if total in deleted and additions:
            surviving = [line for line in range(1, total + 1) if line not in deleted]
            if not surviving or max(additions) >= surviving[-1]:
                new_endings[-1] = ""
    return new_lines, new_endings
# ---------------------------------------------------------------------------
# File operations: resolusi path aman + atomic write
# ---------------------------------------------------------------------------

def _resolve_target(root: Path, rel_path: str) -> Path:
    """Kembalikan path absolut di dalam root, atau tolak dengan aman."""
    rel = normalize_patch_path(rel_path)
    candidate = root.joinpath(*rel.split("/"))

    try:
        st = candidate.lstat()
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise PatchApplyError(f"{rel}: tidak bisa memeriksa path: {exc}") from exc

    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise PatchApplyError(f"{rel}: symlink tidak diizinkan sebagai target")
        if stat.S_ISDIR(st.st_mode):
            raise PatchApplyError(f"{rel}: target adalah direktori, bukan file")

    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PatchApplyError(f"{rel}: tidak bisa me-resolve path: {exc}") from exc
    if not _is_within(resolved, root):
        raise PatchApplyError(f"{rel}: path keluar dari direktori target")

    # Tolak symlink pada komponen parent (mencegah escape lewat symlink).
    current = root
    for part in rel.split("/")[:-1]:
        current = current / part
        try:
            parent_st = current.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise PatchApplyError(f"{rel}: tidak bisa memeriksa parent: {exc}") from exc
        if stat.S_ISLNK(parent_st.st_mode):
            raise PatchApplyError(
                f"{rel}: komponen parent adalah symlink dan tidak diizinkan"
            )
        if not stat.S_ISDIR(parent_st.st_mode):
            raise PatchApplyError(f"{rel}: parent bukan direktori")

    return candidate


_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRFD_SUPPORTED = (
    os.name != "nt"
    and hasattr(os, "O_DIRECTORY")
    and _O_NOFOLLOW != 0
    and os.open in getattr(os, "supports_dir_fd", set())
    and os.rename in getattr(os, "supports_dir_fd", set())
)


def _open_parent_dirfd(
    path: Path,
    root: Path | None = None,
    *,
    create: bool = False,
) -> int:
    """Buka direktori parent sebagai descriptor (POSIX).

    Jika ``root`` diberikan, root tepercaya dibuka lebih dulu lalu setiap
    komponen parent ditelusuri satu per satu dengan ``dir_fd`` dan flag
    ``O_DIRECTORY | O_NOFOLLOW``. Dengan demikian symlink perantara tidak
    pernah diikuti, dan operasi berikutnya relatif terhadap descriptor parent
    sehingga penukaran path setelah validasi tidak mengalihkannya keluar root.

    ``root=None`` adalah fallback lama yang hanya membuka ``path.parent``
    dengan O_NOFOLLOW sehingga hanya komponen terakhir parent terlindungi;
    fallback ini tidak memberi perlindungan penuh terhadap race ancestor.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | _O_NOFOLLOW
    if root is None:
        if create:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise PatchApplyError(
                    f"tidak bisa membuat direktori {path.parent}: {exc}"
                ) from exc
        return os.open(str(path.parent), flags)

    root_abs = Path(os.path.abspath(str(root)))
    path_abs = Path(os.path.abspath(str(path)))
    try:
        relative = path_abs.relative_to(root_abs)
    except ValueError as exc:
        raise PatchApplyError(
            f"{path}: path di luar root tepercaya {root}"
        ) from exc
    parts = relative.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise PatchApplyError(f"{path}: path tidak valid di dalam root tepercaya")

    try:
        dir_fd = os.open(str(root_abs), flags)
    except FileNotFoundError:
        if not create:
            raise
        try:
            root_abs.mkdir(parents=True, exist_ok=True)
            dir_fd = os.open(str(root_abs), flags)
        except OSError as exc:
            raise PatchApplyError(
                f"tidak bisa membuat/membuka root tepercaya {root}: {exc}"
            ) from exc
    except OSError as exc:
        raise PatchApplyError(
            f"tidak bisa membuka root tepercaya {root}: {exc}"
        ) from exc

    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, flags, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o777, dir_fd=dir_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, flags, dir_fd=dir_fd)
            try:
                os.close(dir_fd)
            except OSError:
                pass
            dir_fd = next_fd
    except BaseException:
        try:
            os.close(dir_fd)
        except OSError:
            pass
        raise
    return dir_fd


def _read_bytes_no_follow(
    path: Path,
    *,
    root: Path | None = None,
) -> bytes:
    """Baca file regular tanpa mengikuti symlink.

    Di POSIX, jika root tepercaya diketahui, parent ditelusuri secara
    descriptor-relative dari root lalu file dibuka dengan O_NOFOLLOW. Di
    Windows/fallback non-dirfd, flag O_NOFOLLOW tidak tersedia; pemanggil
    tetap melakukan pemeriksaan lstat dan validasi ulang path. Fallback
    ``root=None`` hanya melindungi komponen terakhir.
    """
    trusted_root = root if root is not None else _ACTIVE_TRUSTED_ROOT.get()
    if _DIRFD_SUPPORTED:
        parent_fd = _open_parent_dirfd(path, trusted_root)
        try:
            fd = os.open(
                path.name,
                os.O_RDONLY | getattr(os, "O_BINARY", 0) | _O_NOFOLLOW,
                dir_fd=parent_fd,
            )
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError(f"bukan file regular: {path}")
                with os.fdopen(fd, "rb") as handle:
                    fd = -1
                    return handle.read()
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        finally:
            try:
                os.close(parent_fd)
            except OSError:
                pass

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | _O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"bukan file regular: {path}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _ensure_target_for_write(root: Path, rel: str, *, must_exist: bool) -> Path:
    """Validasi ulang path tepat sebelum commit (mempersempit TOCTOU).

    Memeriksa symlink pada target dan seluruh parent, containment, tipe file,
    serta keberadaan target sesuai mode operasi.
    """
    target = _resolve_target(root, rel)
    exists = os.path.lexists(str(target))
    if must_exist and not exists:
        raise PatchApplyError(f"{rel}: target hilang sejak validasi")
    if not must_exist and exists:
        raise PatchApplyError(f"{rel}: target sudah ada sejak validasi")
    return target


def _read_regular_file(
    path: Path,
    label: str,
    *,
    root: Path | None = None,
) -> tuple[bytes, int]:
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise PatchApplyError(f"{label}: file tidak ditemukan: {path}") from exc
    except OSError as exc:
        raise PatchApplyError(f"{label}: tidak bisa memeriksa file: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise PatchApplyError(f"{label}: symlink tidak didukung")
    if not stat.S_ISREG(st.st_mode):
        raise PatchApplyError(f"{label}: bukan file regular")
    try:
        data = _read_bytes_no_follow(path, root=root)
    except OSError as exc:
        raise PatchApplyError(f"{label}: gagal membaca file: {exc}") from exc
    return data, stat.S_IMODE(st.st_mode)


def _create_temp_dirfd(parent_fd: int, mode: int = 0o600) -> tuple[int, str]:
    for _ in range(64):
        name = f".pypatch_tmp_{os.getpid()}_{os.urandom(8).hex()}"
        try:
            fd = os.open(
                name,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_BINARY", 0),
                mode,
                dir_fd=parent_fd,
            )
            return fd, name
        except FileExistsError:
            continue
    raise PatchApplyError("gagal membuat nama file sementara yang unik")


def _create_temp_path(parent: Path, mode: int) -> tuple[int, Path]:
    for _ in range(64):
        candidate = parent / f".pypatch_tmp_{os.getpid()}_{os.urandom(8).hex()}"
        try:
            fd = os.open(
                str(candidate),
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_BINARY", 0),
                mode,
            )
            return fd, candidate
        except FileExistsError:
            continue
    raise PatchApplyError("gagal membuat nama file sementara yang unik")


def _apply_explicit_mode(
    fd: int,
    name: str,
    mode: int,
    *,
    target: Path,
    parent_fd: int | None = None,
) -> None:
    """Terapkan mode eksplisit ke file sementara sebelum dipublikasikan.

    Utamakan ``os.fchmod()`` berbasis descriptor. Kegagalan apa pun dari
    operasi permission tidak pernah diabaikan; operasi harus dibatalkan
    sebelum file sementara dipublikasikan. Fallback path-based ``os.chmod()``
    hanya dipakai bila ``fchmod`` tidak tersedia di platform atau secara
    eksplisit melaporkan ``NotImplementedError``; kegagalan fallback tetap
    dipropagasikan sebagai error.
    """
    fchmod = getattr(os, "fchmod", None)
    try:
        if fchmod is not None:
            try:
                fchmod(fd, mode)
            except NotImplementedError:
                fchmod = None
            else:
                return
        if parent_fd is not None:
            os.chmod(name, mode, dir_fd=parent_fd)
        else:
            os.chmod(name, mode)
    except (OSError, NotImplementedError, TypeError) as exc:
        raise PatchApplyError(
            f"gagal mengatur mode {mode:04o} untuk {target}: {exc}"
        ) from exc


def _cleanup_created_target(
    fd: int,
    name: str,
    *,
    parent_fd: int | None = None,
    path: Path | None = None,
) -> None:
    """Tutup descriptor dan hapus target O_EXCL hanya jika masih file yang sama.

    Identitas ``(st_dev, st_ino)`` dibandingkan sebelum unlink sehingga target
    yang sudah diganti proses eksternal tidak ikut dihapus saat pembersihan
    kegagalan permission.
    """
    identity: tuple[int, int] | None = None
    try:
        own = os.fstat(fd)
        identity = (own.st_dev, own.st_ino)
    except OSError:
        identity = None
    try:
        os.close(fd)
    except OSError:
        pass
    if identity is None:
        return
    try:
        if parent_fd is not None:
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        elif path is not None:
            current = os.lstat(path)
        else:
            return
    except OSError:
        return
    if not stat.S_ISREG(current.st_mode):
        return
    if (current.st_dev, current.st_ino) != identity:
        return
    try:
        if parent_fd is not None:
            os.unlink(name, dir_fd=parent_fd)
        elif path is not None:
            os.unlink(path)
    except OSError:
        pass


def _atomic_write_dirfd(
    path: Path,
    data: bytes,
    mode: int | None,
    *,
    root: Path | None = None,
    create: bool = False,
) -> None:
    parent_fd = -1
    tmp_name = ""
    fd = -1
    try:
        parent_fd = _open_parent_dirfd(path, root, create=create)
        effective_mode = mode
        if effective_mode is None:
            existing_st = None
            try:
                existing_st = os.stat(
                    path.name, dir_fd=parent_fd, follow_symlinks=False
                )
            except (OSError, NotImplementedError, TypeError):
                existing_st = None
            if existing_st is not None and stat.S_ISREG(existing_st.st_mode):
                effective_mode = stat.S_IMODE(existing_st.st_mode)
        create_mode = (
            0o600 if effective_mode is not None else _DEFAULT_CREATE_MODE
        )
        fd, tmp_name = _create_temp_dirfd(parent_fd, create_mode)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if effective_mode is not None:
                _apply_explicit_mode(
                    handle.fileno(),
                    tmp_name,
                    effective_mode,
                    target=path,
                    parent_fd=parent_fd,
                )
        os.replace(
            tmp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd
        )
        tmp_name = ""
    except PatchApplyError:
        raise
    except OSError as exc:
        raise PatchApplyError(f"gagal menulis {path}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        if parent_fd >= 0:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _atomic_write_bytes(path: Path, data: bytes, mode: int | None = None) -> None:
    """Tulis file melalui file sementara di direktori yang sama + os.replace.

    ``mode`` eksplisit diterapkan lewat descriptor sebelum publikasi (pada
    platform POSIX dengan mode bit lengkap, nilainya dipulihkan persis;
    platform lain mengikuti dukungan mode platform dan kegagalannya tidak
    diabaikan). Jika ``mode`` None, file yang sudah ada mempertahankan mode
    saat ini dan file baru memakai default normal 0666 & ~umask tanpa
    memanggil os.umask().
    """
    root = _ACTIVE_TRUSTED_ROOT.get()
    if _DIRFD_SUPPORTED and root is not None:
        _atomic_write_dirfd(path, data, mode, root=root, create=True)
        return

    parent = path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PatchApplyError(f"tidak bisa membuat direktori {parent}: {exc}") from exc

    if _DIRFD_SUPPORTED:
        _atomic_write_dirfd(path, data, mode, root=root, create=False)
        return

    effective_mode = mode
    if effective_mode is None:
        try:
            existing_st = path.lstat()
        except OSError:
            existing_st = None
        if existing_st is not None and stat.S_ISREG(existing_st.st_mode):
            effective_mode = stat.S_IMODE(existing_st.st_mode)
    create_mode = 0o600 if effective_mode is not None else _DEFAULT_CREATE_MODE
    fd = -1
    tmp_name = ""
    try:
        fd, tmp_path = _create_temp_path(parent, create_mode)
        tmp_name = str(tmp_path)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if effective_mode is not None:
                _apply_explicit_mode(
                    handle.fileno(),
                    tmp_name,
                    effective_mode,
                    target=path,
                )
        os.replace(tmp_name, path)
        tmp_name = ""
    except PatchApplyError:
        raise
    except OSError as exc:
        raise PatchApplyError(f"gagal menulis {path}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _atomic_create_dirfd(
    path: Path,
    data: bytes,
    mode: int | None,
    *,
    root: Path | None = None,
    create: bool = False,
) -> None:
    parent_fd = -1
    tmp_name = ""
    fd = -1
    create_mode = 0o600 if mode is not None else _DEFAULT_CREATE_MODE
    try:
        parent_fd = _open_parent_dirfd(path, root, create=create)
        fd, tmp_name = _create_temp_dirfd(parent_fd, create_mode)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if mode is not None:
                _apply_explicit_mode(
                    handle.fileno(),
                    tmp_name,
                    mode,
                    target=path,
                    parent_fd=parent_fd,
                )

        try:
            os.link(
                tmp_name,
                path.name,
                src_dir_fd=parent_fd,
                dst_dir_fd=parent_fd,
            )
        except FileExistsError as exc:
            raise PatchApplyError(f"file sudah ada: {path}") from exc
        except (OSError, TypeError):
            pass
        else:
            # Target sudah dibuat secara atomik; kegagalan menghapus file
            # sementara tidak boleh memicu fallback yang akan gagal karena
            # target sudah ada.
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
                tmp_name = ""
            except OSError:
                pass
            return

        # Fallback non-clobber jika hard-link relatif descriptor tidak tersedia.
        try:
            out_fd = os.open(
                path.name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                create_mode,
                dir_fd=parent_fd,
            )
        except FileExistsError as exc:
            raise PatchApplyError(f"file sudah ada: {path}") from exc
        try:
            with os.fdopen(out_fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
                if mode is not None:
                    _apply_explicit_mode(
                        handle.fileno(),
                        path.name,
                        mode,
                        target=path,
                        parent_fd=parent_fd,
                    )
        except BaseException:
            _cleanup_created_target(out_fd, path.name, parent_fd=parent_fd)
            raise
        else:
            try:
                os.close(out_fd)
            except OSError:
                pass
    except PatchApplyError:
        raise
    except OSError as exc:
        raise PatchApplyError(f"gagal membuat {path}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        if parent_fd >= 0:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _atomic_create_bytes(
    path: Path,
    data: bytes,
    mode: int | None = None,
) -> None:
    """Buat file baru tanpa pernah menimpa file yang sudah ada.

    ``mode=None`` memakai default normal 0666 & ~umask (kernel menerapkan
    umask saat file dibuat, tanpa os.umask()). ``mode`` eksplisit diterapkan
    lewat descriptor sebelum file dipublikasikan; pada POSIX nilainya
    dipulihkan persis, sedangkan platform tanpa mode bit POSIX lengkap
    mengikuti dukungan platform dan kegagalan mode tetap dilaporkan. Utamakan
    hard-link dari file sementara (atomic, gagal jika target ada); fallback ke
    O_EXCL jika filesystem tidak mendukung hard-link.
    """
    root = _ACTIVE_TRUSTED_ROOT.get()
    if _DIRFD_SUPPORTED and root is not None:
        _atomic_create_dirfd(path, data, mode, root=root, create=True)
        return

    parent = path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise PatchApplyError(f"tidak bisa membuat direktori {parent}: {exc}") from exc

    if _DIRFD_SUPPORTED:
        _atomic_create_dirfd(path, data, mode, root=root, create=False)
        return

    create_mode = 0o600 if mode is not None else _DEFAULT_CREATE_MODE
    fd = -1
    tmp_name = ""
    try:
        fd, tmp_path = _create_temp_path(parent, create_mode)
        tmp_name = str(tmp_path)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if mode is not None:
                _apply_explicit_mode(
                    handle.fileno(),
                    tmp_name,
                    mode,
                    target=path,
                )

        try:
            os.link(tmp_name, path)
            return
        except FileExistsError as exc:
            raise PatchApplyError(f"file sudah ada: {path}") from exc
        except OSError:
            pass

        # Fallback non-clobber.
        try:
            out_fd = os.open(
                str(path),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                create_mode,
            )
        except FileExistsError as exc:
            raise PatchApplyError(f"file sudah ada: {path}") from exc
        try:
            with os.fdopen(out_fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
                if mode is not None:
                    _apply_explicit_mode(
                        handle.fileno(),
                        str(path),
                        mode,
                        target=path,
                    )
        except BaseException:
            _cleanup_created_target(out_fd, str(path), path=path)
            raise
        else:
            try:
                os.close(out_fd)
            except OSError:
                pass
    except PatchApplyError:
        raise
    except OSError as exc:
        raise PatchApplyError(f"gagal membuat {path}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def _unlink_path(path: Path, *, root: Path | None = None) -> None:
    trusted_root = root if root is not None else _ACTIVE_TRUSTED_ROOT.get()
    if _DIRFD_SUPPORTED:
        parent_fd = _open_parent_dirfd(path, trusted_root)
        try:
            os.unlink(path.name, dir_fd=parent_fd)
        finally:
            try:
                os.close(parent_fd)
            except OSError:
                pass
        return
    path.unlink()


def _rmdir_path(path: Path, *, root: Path | None = None) -> None:
    trusted_root = root if root is not None else _ACTIVE_TRUSTED_ROOT.get()
    if _DIRFD_SUPPORTED:
        parent_fd = _open_parent_dirfd(path, trusted_root)
        try:
            os.rmdir(path.name, dir_fd=parent_fd)
        finally:
            try:
                os.close(parent_fd)
            except OSError:
                pass
        return
    path.rmdir()


def _path_depth(rel_path: str) -> int:
    return rel_path.count("/")


def _remove_empty_dirs(root: Path, rel_dirs: list[str]) -> None:
    for rel in sorted(rel_dirs, key=_path_depth, reverse=True):
        try:
            rel_norm = normalize_patch_path(rel)
            symlink = _symlink_component(root, rel_norm)
        except (PatchSyntaxError, OSError):
            continue
        if symlink is not None:
            continue
        path = root.joinpath(*rel_norm.split("/"))
        try:
            if not _is_within(path.resolve(strict=False), root):
                continue
            _rmdir_path(path, root=root)
        except (OSError, PatchApplyError):
            pass


# ---------------------------------------------------------------------------
# Perencanaan transaksi
# ---------------------------------------------------------------------------

@dataclass
class PlannedChange:
    rel_path: str
    target: Path
    mode: str                       # "create" | "modify" | "delete"
    before: bytes | None
    before_mode: int | None
    after: bytes | None
    lines_before: int
    lines_after: int

    @property
    def summary(self) -> str:
        if self.mode == "create":
            return f"NEW    {self.rel_path} ({self.lines_after} baris)"
        if self.mode == "delete":
            return f"DELETE {self.rel_path} ({self.lines_before} baris)"
        return (
            f"MODIFY {self.rel_path} "
            f"({self.lines_before} -> {self.lines_after} baris)"
        )


@dataclass
class Plan:
    root: Path
    changes: list[PlannedChange] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)
    created_dirs: list[str] = field(default_factory=list)


def _plan_block(block: FileBlock, root: Path) -> PlannedChange:
    rel = block.path
    if block.mode == "modify" and block.old_path != block.new_path:
        raise PatchApplyError(f"{rel}: rename (path lama != path baru) tidak didukung")

    target = _resolve_target(root, rel)

    if block.mode == "new":
        try:
            st = target.lstat()
        except FileNotFoundError:
            st = None
        except OSError as exc:
            raise PatchApplyError(f"{rel}: tidak bisa memeriksa target: {exc}") from exc
        if st is not None:
            raise PatchApplyError(f"{rel}: file sudah ada; 'new file' tidak menimpa")

        content = _build_new_file(block.ops, rel)
        after = ("\n".join(content) + ("\n" if content else "")).encode("utf-8")
        return PlannedChange(
            rel_path=rel,
            target=target,
            mode="create",
            before=None,
            before_mode=None,
            after=after,
            lines_before=0,
            lines_after=len(content),
        )

    data, file_mode = _read_regular_file(target, rel, root=root)
    if block.mode == "delete":
        doc = decode_text_document(data, rel)
        _apply_ops_document(doc, block.ops, rel)
        _validate_delete_coverage(block, len(doc.lines))
        return PlannedChange(
            rel_path=rel,
            target=target,
            mode="delete",
            before=data,
            before_mode=file_mode,
            after=None,
            lines_before=len(doc.lines),
            lines_after=0,
        )

    doc = decode_text_document(data, rel)
    if block.ops:
        new_lines, new_endings = _apply_block_to_document(block, doc, rel)
        after = _encode_document(doc, new_lines, new_endings)
    else:
        new_lines = doc.lines
        after = data
    return PlannedChange(
        rel_path=rel,
        target=target,
        mode="modify",
        before=data,
        before_mode=file_mode,
        after=after,
        lines_before=len(doc.lines),
        lines_after=len(new_lines),
    )


def _missing_parent_dirs(root: Path, target: Path) -> list[str]:
    dirs: list[Path] = []
    current = target.parent
    while not _same_path(current, root):
        if not _is_within(current, root):
            break
        try:
            st = current.lstat()
        except FileNotFoundError:
            dirs.append(current)
            current = current.parent
            continue
        except OSError:
            break
        if not stat.S_ISDIR(st.st_mode):
            # Akan ditangani oleh validasi konflik/commit.
            break
        break
    result: list[str] = []
    for directory in reversed(dirs):
        try:
            result.append(directory.relative_to(root).as_posix())
        except ValueError:
            continue
    return result


def build_plan(patch: PyPatch, target_dir: Path | str) -> Plan:
    """Validasi seluruh blok dan hitung perubahan tanpa menulis apa pun."""
    target = Path(target_dir)
    try:
        if not target.exists():
            raise PatchApplyError(f"Direktori target tidak ditemukan: {target}")
        if not target.is_dir():
            raise PatchApplyError(f"Target bukan direktori: {target}")
        root = target.resolve(strict=True)
    except OSError as exc:
        raise PatchApplyError(f"Tidak bisa mengakses direktori target: {exc}") from exc

    plan = Plan(root=root)
    seen: dict[str, str] = {}

    for block in patch.blocks:
        rel = block.path
        try:
            change = _plan_block(block, root)
            key = _path_key(change.target)
            if key in seen:
                raise PatchApplyError(
                    f"{rel}: blok ganda untuk path yang sama "
                    f"(sudah dipakai oleh {seen[key]})"
                )
            seen[key] = rel
            plan.changes.append(change)
        except PyPatchError as exc:
            message = str(exc)
            prefix = f"{rel}: "
            message = message.removeprefix(prefix)
            plan.errors.append((rel, message))
        except OSError as exc:
            plan.errors.append((rel, f"operasi file gagal: {exc}"))

    # Konflik parent/child: file target tidak boleh menjadi parent dari target
    # lain dalam transaksi yang sama (termasuk delete + create child), karena
    # rollback/undo tidak dapat memulihkan tipe file dan direktori secara
    # deterministik.
    # Cek lewat ancestor langsung: O(n * kedalaman path), bukan O(n^2).
    changes_by_key = {_path_key(change.target): change for change in plan.changes}
    conflict_errors: list[tuple[str, str]] = []
    reported: set[tuple[str, str]] = set()
    for change in plan.changes:
        current = change.target.parent
        while _is_within(current, root) and not _same_path(current, root):
            outer = changes_by_key.get(_path_key(current))
            if outer is not None:
                pair = (outer.rel_path, change.rel_path)
                if pair not in reported:
                    reported.add(pair)
                    conflict_errors.append(
                        (
                            outer.rel_path,
                            (
                                f"path konflik: {outer.rel_path} adalah file induk "
                                f"dari {change.rel_path}"
                            ),
                        )
                    )
            current = current.parent
    plan.errors.extend(conflict_errors)

    dirs: set[str] = set()
    for change in plan.changes:
        dirs.update(_missing_parent_dirs(root, change.target))
    plan.created_dirs = sorted(dirs, key=lambda value: (_path_depth(value), value))
    return plan


def _rollback(plan: Plan, committed: list[PlannedChange]) -> list[str]:
    errors: list[str] = []
    with _trusted_root_scope(plan.root):
        for change in reversed(committed):
            try:
                target = _resolve_target(plan.root, change.rel_path)
                if change.before is None:
                    # File yang dibuat patch: hapus hanya jika masih berisi
                    # state pasca-apply yang kita tulis; jangan sentuh target
                    # eksternal yang muncul/menggantikannya.
                    if not os.path.lexists(str(target)):
                        continue
                    st = target.lstat()
                    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                        raise PatchApplyError(
                            "target berubah jenis saat rollback; tidak dihapus"
                        )
                    current = _read_bytes_no_follow(target, root=plan.root)
                    if change.after is not None and current != change.after:
                        raise PatchApplyError(
                            "isi file berubah saat rollback; tidak menghapus"
                        )
                    _unlink_path(target, root=plan.root)
                elif change.mode == "delete":
                    # File yang dihapus patch: target seharusnya tidak ada.
                    # Jika file asli masih ada (mis. unlink gagal) dan isinya
                    # utuh, state awal sudah tercapai. Jika target eksternal
                    # muncul, jangan ditimpa; gunakan atomic no-clobber create
                    # saat memulihkan file yang memang hilang.
                    if os.path.lexists(str(target)):
                        st = target.lstat()
                        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                            raise PatchApplyError(
                                "target berubah jenis saat rollback; tidak ditimpa"
                            )
                        current = _read_bytes_no_follow(target, root=plan.root)
                        if current != change.before:
                            raise PatchApplyError(
                                "target sudah ada saat rollback dengan isi "
                                "berbeda; tidak menimpa"
                            )
                    else:
                        _atomic_create_bytes(
                            target, change.before, change.before_mode
                        )
                else:
                    # File yang dimodifikasi: jika masih ada, verifikasi isi
                    # pasca-apply lalu pulihkan dengan mode asli. Jika hilang,
                    # pulihkan lewat no-clobber create.
                    if os.path.lexists(str(target)):
                        st = target.lstat()
                        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                            raise PatchApplyError(
                                "target berubah jenis saat rollback; tidak ditulis"
                            )
                        current = _read_bytes_no_follow(target, root=plan.root)
                        if change.after is not None and current == change.after:
                            target = _ensure_target_for_write(
                                plan.root, change.rel_path, must_exist=True
                            )
                            _atomic_write_bytes(
                                target, change.before, change.before_mode
                            )
                        elif current != change.before:
                            raise PatchApplyError(
                                "isi file berubah saat rollback; tidak ditimpa"
                            )
                    else:
                        _atomic_create_bytes(
                            target, change.before, change.before_mode
                        )
            except (OSError, PyPatchError) as exc:
                errors.append(f"{change.rel_path}: {exc}")
        _remove_empty_dirs(plan.root, plan.created_dirs)
    return errors


def commit_plan(plan: Plan, backup_dir: Path | None = None) -> None:
    """Terapkan seluruh perubahan; rollback semua yang sudah ditulis jika gagal."""
    if plan.errors:
        raise PlanError(plan.errors)

    deletes = [change for change in plan.changes if change.mode == "delete"]
    others = sorted(
        (change for change in plan.changes if change.mode != "delete"),
        key=lambda change: (_path_depth(change.rel_path), change.rel_path),
    )
    ordered = deletes + others

    committed: list[PlannedChange] = []
    with _trusted_root_scope(plan.root):
        try:
            for change in ordered:
                if change.mode == "create":
                    after = change.after
                    if after is None:
                        raise PatchApplyError(
                            f"{change.rel_path}: data hasil perubahan tidak tersedia"
                        )
                    target = _ensure_target_for_write(
                        plan.root, change.rel_path, must_exist=False
                    )
                    _atomic_create_bytes(target, after)
                    committed.append(change)
                else:
                    target = _ensure_target_for_write(
                        plan.root, change.rel_path, must_exist=True
                    )
                    st = target.lstat()
                    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                        raise PatchApplyError(
                            f"{change.rel_path}: target berubah jenis sejak validasi"
                        )
                    if (
                        _read_bytes_no_follow(target, root=plan.root)
                        != change.before
                    ):
                        raise PatchApplyError(
                            f"{change.rel_path}: file berubah sejak validasi; "
                            "transaksi dibatalkan"
                        )
                    # Setelah verifikasi, aman untuk memasukkan perubahan ke
                    # rollback: restore data 'before' juga benar jika operasi
                    # ternyata gagal sebelum mengganti file.
                    committed.append(change)
                    if change.mode == "delete":
                        _unlink_path(target, root=plan.root)
                    else:
                        after = change.after
                        if after is None:
                            raise PatchApplyError(
                                f"{change.rel_path}: data hasil perubahan tidak tersedia"
                            )
                        _atomic_write_bytes(target, after, change.before_mode)
        except BaseException as exc:
            rollback_errors = _rollback(plan, committed)
            if backup_dir is not None and not rollback_errors:
                shutil.rmtree(backup_dir, ignore_errors=True)

            detail = (
                "semua perubahan berhasil dibatalkan"
                if not rollback_errors
                else "rollback TIDAK lengkap: " + "; ".join(rollback_errors)
            )

            if not isinstance(exc, Exception):
                print(
                    c(f"❌ Gagal di tengah transaksi; {detail}.", C.RED, sys.stderr),
                    file=sys.stderr,
                )
                if backup_dir is not None and backup_dir.exists():
                    print(f"💡 Backup: {backup_dir}", file=sys.stderr)
                raise

            message = f"{exc}; {detail}"
            if backup_dir is not None and backup_dir.exists():
                message += f"; backup: {backup_dir}"
            raise PatchApplyError(message) from exc
# ---------------------------------------------------------------------------
# Backup & undo
# ---------------------------------------------------------------------------

@dataclass
class BackupEntry:
    rel_path: str
    existed: bool
    data: bytes | None
    mode: int | None
    # State pasca-apply (manifest v3). None berarti manifest lama yang tidak
    # menyimpan metadata ini; deteksi konflik undo tidak dapat dilakukan.
    after_exists: bool | None = None
    after_sha256: str | None = None
    after_size: int | None = None


@dataclass
class BackupManifest:
    root: Path
    target: Path
    entries: list[BackupEntry]
    dirs: list[str]
    legacy: bool
    backup_id: str = ""
    created: str = ""
    patch_file: str | None = None
    patch_version: int | None = None
    layout: str = "legacy"
    tool_version: str | None = None


def create_backup(plan: Plan) -> Path:
    """Buat backup dari data 'before' yang sudah dibaca saat perencanaan."""
    root = Path(tempfile.mkdtemp(prefix="pypatch_backup_"))
    try:
        with _trusted_root_scope(root):
            files: list[dict[str, object]] = []
            for change in plan.changes:
                entry: dict[str, object] = {
                    "path": change.rel_path,
                    "existed": change.before is not None,
                    "after_exists": change.after is not None,
                }
                if change.after is not None:
                    entry.update(
                        {
                            "after_sha256": hashlib.sha256(change.after).hexdigest(),
                            "after_size": len(change.after),
                        }
                    )
                if change.before is not None:
                    digest = hashlib.sha256(change.before).hexdigest()
                    entry.update(
                        {
                            "sha256": digest,
                            "size": len(change.before),
                            "mode": change.before_mode,
                        }
                    )
                    dst = root.joinpath(*change.rel_path.split("/"))
                    _atomic_write_bytes(dst, change.before, 0o600)
                    stored = _read_bytes_no_follow(dst, root=root)
                    if hashlib.sha256(stored).hexdigest() != digest:
                        raise BackupError(
                            f"backup tidak konsisten untuk {change.rel_path}"
                        )
                files.append(entry)

            manifest = {
                "format": BACKUP_FORMAT,
                "version": BACKUP_VERSION,
                "tool_version": __version__,
                "created": datetime.now(UTC).isoformat(),
                "target": str(plan.root),
                "dirs": list(plan.created_dirs),
                "files": files,
            }
            payload = json.dumps(
                manifest, indent=2, ensure_ascii=True
            ).encode("utf-8")
            _atomic_write_bytes(root / BACKUP_MARKER, payload, 0o600)
            return root
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise


def backup_blocks(patch: PyPatch, target: Path) -> Path:
    """API kompatibilitas: validasi patch lalu buat backup."""
    plan = build_plan(patch, target)
    if plan.errors:
        raise PlanError(plan.errors)
    return create_backup(plan)


def _manifest_error(message: str) -> BackupError:
    return BackupError(f"Backup tidak valid: {message}")


def _is_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdefABCDEF" for ch in value)
    )


def load_backup(
    backup_dir: Path | str,
    *,
    trusted_target: Path | str | None = None,
    strict_originals: bool = True,
) -> BackupManifest:
    """Muat dan validasi manifest backup.

    ``trusted_target`` adalah trust anchor opsional: jika diberikan, field
    ``target`` pada manifest harus menunjuk direktori yang sama. Backup yang
    tidak tepercaya tidak boleh menentukan lokasi tulis sendiri; pemanggil
    (CLI) mewajibkan konfirmasi target ketika target berbeda dari direktori
    kerja. ``strict_originals=False`` hanya dipakai untuk laporan dry-run:
    berkas asli yang hilang/rusak ditandai sebagai tak dapat dipulihkan
    alih-alih menggagalkan pemuatan.
    """
    directory = Path(backup_dir)
    try:
        if not directory.exists():
            raise _manifest_error(f"direktori tidak ditemukan: {directory}")
        directory_st = directory.lstat()
        if stat.S_ISLNK(directory_st.st_mode):
            raise _manifest_error("direktori backup adalah symlink")
        if not stat.S_ISDIR(directory_st.st_mode):
            raise _manifest_error(f"bukan direktori: {directory}")
    except OSError as exc:
        raise _manifest_error(f"tidak bisa mengakses {directory}: {exc}") from exc
    try:
        backup_root = directory.resolve(strict=True)
    except OSError as exc:
        raise _manifest_error(
            f"direktori backup tidak bisa di-resolve: {exc}"
        ) from exc

    marker = backup_root / BACKUP_MARKER
    if not os.path.lexists(str(marker)):
        legacy_marker = backup_root / LEGACY_BACKUP_MARKER
        if os.path.lexists(str(legacy_marker)):
            marker = legacy_marker
    try:
        marker_st = marker.lstat()
    except FileNotFoundError as exc:
        raise _manifest_error(
            f"marker '{BACKUP_MARKER}' tidak ditemukan"
        ) from exc
    except OSError as exc:
        raise _manifest_error(f"tidak bisa memeriksa manifest: {exc}") from exc
    if stat.S_ISLNK(marker_st.st_mode):
        raise _manifest_error("marker backup adalah symlink")
    if not stat.S_ISREG(marker_st.st_mode):
        raise _manifest_error(f"marker '{BACKUP_MARKER}' bukan file regular")
    if marker_st.st_size > MAX_BACKUP_MANIFEST_BYTES:
        raise _manifest_error(
            f"manifest terlalu besar (>{MAX_BACKUP_MANIFEST_BYTES} byte)"
        )

    try:
        raw = _read_bytes_no_follow(marker, root=backup_root)
    except OSError as exc:
        raise _manifest_error(f"tidak bisa membaca manifest: {exc}") from exc
    if len(raw) > MAX_BACKUP_MANIFEST_BYTES:
        raise _manifest_error("manifest berubah ukuran saat dibaca")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _manifest_error("manifest rusak atau bukan JSON valid") from exc

    if not isinstance(payload, dict):
        raise _manifest_error("manifest harus berupa objek JSON")

    fmt = payload.get("format")
    version = payload.get("version")
    legacy = fmt is None and version is None
    if (fmt is None) != (version is None):
        raise _manifest_error("field 'format' dan 'version' harus ada bersama")
    if fmt is not None and fmt != BACKUP_FORMAT:
        raise _manifest_error(f"format tidak dikenal: {fmt!r}")
    if version is not None and (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version < 1
        or version > BACKUP_VERSION
    ):
        raise _manifest_error(f"versi backup tidak didukung: {version!r}")

    target_raw = payload.get("target")
    if not isinstance(target_raw, str) or not target_raw.strip():
        raise _manifest_error("field 'target' hilang atau tidak valid")
    target = Path(target_raw)
    if not target.is_absolute():
        raise _manifest_error("field 'target' harus berupa path absolut")
    try:
        target_st = target.lstat()
    except FileNotFoundError:
        target_st = None
    except OSError as exc:
        raise _manifest_error(f"tidak bisa memeriksa target: {exc}") from exc
    if target_st is not None:
        if stat.S_ISLNK(target_st.st_mode):
            raise _manifest_error("field 'target' tidak boleh berupa symlink")
        if not stat.S_ISDIR(target_st.st_mode):
            raise _manifest_error("field 'target' harus berupa direktori")
    try:
        target = target.resolve(strict=False)
    except OSError as exc:
        raise _manifest_error(f"target tidak bisa di-resolve: {exc}") from exc

    if trusted_target is not None:
        try:
            trusted = Path(trusted_target).resolve(strict=False)
        except OSError as exc:
            raise _manifest_error(
                f"target tepercaya tidak bisa di-resolve: {exc}"
            ) from exc
        if not _same_path(target, trusted):
            raise _manifest_error(
                f"target manifest ({target}) tidak cocok dengan target "
                f"tepercaya ({trusted})"
            )

    files_raw = payload.get("files")
    if not isinstance(files_raw, list):
        raise _manifest_error("field 'files' harus berupa daftar")

    entries: list[BackupEntry] = []

    original_dir_rel: str | None = None
    original_dir_raw = payload.get("original_dir")
    if original_dir_raw is not None:
        if not isinstance(original_dir_raw, str):
            raise _manifest_error("field 'original_dir' tidak valid")
        try:
            original_dir_rel = normalize_patch_path(
                original_dir_raw, label="original_dir"
            )
            od_symlink = _symlink_component(backup_root, original_dir_rel)
        except (PatchSyntaxError, OSError) as exc:
            raise _manifest_error(str(exc)) from exc
        if od_symlink is not None:
            raise _manifest_error(
                f"direktori original adalah symlink: {original_dir_rel}"
            )
        od_path = backup_root.joinpath(*original_dir_rel.split("/"))
        try:
            if not _is_within(od_path.resolve(strict=False), backup_root):
                raise _manifest_error("original_dir keluar dari direktori backup")
        except OSError as exc:
            raise _manifest_error(f"original_dir tidak bisa diperiksa: {exc}") from exc

    seen: set[str] = set()
    requires_after_state = version is not None and version >= 3

    for idx, item in enumerate(files_raw):
        if not isinstance(item, dict):
            raise _manifest_error(f"entri files[{idx}] bukan objek")
        path_raw = item.get("path")
        existed = item.get("existed")
        if not isinstance(path_raw, str):
            raise _manifest_error(f"entri files[{idx}].path tidak valid")
        if not isinstance(existed, bool):
            raise _manifest_error(f"entri files[{idx}].existed tidak valid")
        try:
            rel = normalize_patch_path(path_raw, label=f"files[{idx}].path")
        except PatchSyntaxError as exc:
            raise _manifest_error(str(exc)) from exc

        key = os.path.normcase(rel)
        if key in seen:
            raise _manifest_error(f"path ganda pada manifest: {rel}")
        seen.add(key)

        try:
            symlink = _symlink_component(target, rel)
        except OSError as exc:
            raise _manifest_error(f"tidak bisa memeriksa target {rel}: {exc}") from exc
        if symlink is not None:
            raise _manifest_error(
                f"komponen target adalah symlink: {rel} ({symlink})"
            )

        destination = target.joinpath(*rel.split("/"))
        try:
            if not _is_within(destination.resolve(strict=False), target):
                raise _manifest_error(f"path keluar dari target: {rel}")
        except OSError as exc:
            raise _manifest_error(f"tidak bisa memeriksa target {rel}: {exc}") from exc

        data: bytes | None = None
        mode: int | None = None
        if existed:
            original_raw = item.get("original")
            if original_raw is not None:
                if not isinstance(original_raw, str):
                    raise _manifest_error(f"field original tidak valid untuk {rel}")
                try:
                    original_rel = normalize_patch_path(
                        original_raw, label=f"files[{idx}].original"
                    )
                except PatchSyntaxError as exc:
                    raise _manifest_error(str(exc)) from exc
            elif original_dir_rel is not None:
                original_rel = f"{original_dir_rel}/{rel}"
            else:
                original_rel = rel
            source = backup_root.joinpath(*original_rel.split("/"))
            original_ok = True
            try:
                source_symlink = _symlink_component(backup_root, original_rel)
            except OSError as exc:
                if strict_originals:
                    raise _manifest_error(
                        f"tidak bisa memeriksa berkas backup {rel}: {exc}"
                    ) from exc
                source_symlink = original_rel
                original_ok = False
            if source_symlink is not None:
                if strict_originals:
                    raise _manifest_error(
                        f"berkas backup adalah symlink: {rel} ({source_symlink})"
                    )
                original_ok = False
            if original_ok:
                try:
                    if not _is_within(source.resolve(strict=False), backup_root):
                        if strict_originals:
                            raise _manifest_error(
                                f"berkas backup keluar dari direktori backup: {rel}"
                            )
                        original_ok = False
                    else:
                        source_st = source.lstat()
                except FileNotFoundError as exc:
                    if strict_originals:
                        raise _manifest_error(f"berkas backup hilang: {rel}") from exc
                    original_ok = False
                except OSError as exc:
                    if strict_originals:
                        raise _manifest_error(
                            f"tidak bisa memeriksa berkas backup {rel}: {exc}"
                        ) from exc
                    original_ok = False
                else:
                    if not original_ok:
                        pass
                    elif not stat.S_ISREG(source_st.st_mode):
                        if strict_originals:
                            raise _manifest_error(
                                f"berkas backup bukan file regular: {rel}"
                            )
                        original_ok = False
                    else:
                        try:
                            data = _read_bytes_no_follow(source, root=backup_root)
                        except OSError as exc:
                            if strict_originals:
                                raise _manifest_error(
                                    f"tidak bisa membaca backup {rel}: {exc}"
                                ) from exc
                            original_ok = False
            if original_ok:
                digest = item.get("sha256")
                if digest is None:
                    if not legacy:
                        if strict_originals:
                            raise _manifest_error(f"checksum hilang untuk {rel}")
                        original_ok = False
                else:
                    if not _is_sha256_hex(digest):
                        if strict_originals:
                            raise _manifest_error(f"checksum tidak valid untuk {rel}")
                        original_ok = False
                    elif data is not None:
                        actual = hashlib.sha256(data).hexdigest()
                        if not hmac.compare_digest(actual, digest.lower()):
                            if strict_originals:
                                raise _manifest_error(f"checksum tidak cocok untuk {rel}")
                            original_ok = False
            if original_ok:
                size_raw = item.get("size")
                if size_raw is None:
                    if not legacy:
                        if strict_originals:
                            raise _manifest_error(f"ukuran hilang untuk {rel}")
                        original_ok = False
                elif (
                    isinstance(size_raw, bool)
                    or not isinstance(size_raw, int)
                    or size_raw < 0
                ):
                    raise _manifest_error(f"ukuran tidak valid untuk {rel}")
                elif data is None or size_raw != len(data):
                    if strict_originals:
                        raise _manifest_error(f"ukuran tidak cocok untuk {rel}")
                    original_ok = False
            if not original_ok:
                data = None

            mode_raw = item.get("mode")
            if mode_raw is not None:
                if (
                    isinstance(mode_raw, bool)
                    or not isinstance(mode_raw, int)
                    or not 0 <= mode_raw <= 0o7777
                ):
                    raise _manifest_error(f"mode tidak valid untuk {rel}")
                mode = stat.S_IMODE(mode_raw)

        after_exists_raw = item.get("after_exists")
        after_exists: bool | None
        after_sha256: str | None = None
        after_size: int | None = None
        if after_exists_raw is None:
            if requires_after_state:
                raise _manifest_error(
                    f"metadata state pasca-apply hilang untuk {rel}"
                )
            after_exists = None
        else:
            if not isinstance(after_exists_raw, bool):
                raise _manifest_error(
                    f"after_exists tidak valid untuk {rel}"
                )
            after_exists = after_exists_raw
            if after_exists:
                after_digest_raw = item.get("after_sha256")
                after_size_raw = item.get("after_size")
                if not _is_sha256_hex(after_digest_raw):
                    raise _manifest_error(
                        f"after_sha256 tidak valid untuk {rel}"
                    )
                if (
                    isinstance(after_size_raw, bool)
                    or not isinstance(after_size_raw, int)
                    or after_size_raw < 0
                ):
                    raise _manifest_error(
                        f"after_size tidak valid untuk {rel}"
                    )
                after_sha256 = after_digest_raw.lower()
                after_size = after_size_raw
            elif (
                item.get("after_sha256") is not None
                or item.get("after_size") is not None
            ):
                raise _manifest_error(
                    f"metadata after tidak konsisten untuk {rel}"
                )

        entries.append(
            BackupEntry(
                rel_path=rel,
                existed=existed,
                data=data,
                mode=mode,
                after_exists=after_exists,
                after_sha256=after_sha256,
                after_size=after_size,
            )
        )

    dirs_raw = payload.get("dirs", [])
    if dirs_raw is None:
        dirs_raw = []
    if not isinstance(dirs_raw, list):
        raise _manifest_error("field 'dirs' harus berupa daftar")
    dirs: list[str] = []
    seen_dirs: set[str] = set()
    for idx, raw_dir in enumerate(dirs_raw):
        if not isinstance(raw_dir, str):
            raise _manifest_error(f"dirs[{idx}] tidak valid")
        try:
            rel_dir = normalize_patch_path(raw_dir, label=f"dirs[{idx}]")
        except PatchSyntaxError as exc:
            raise _manifest_error(str(exc)) from exc
        key = os.path.normcase(rel_dir)
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        try:
            symlink = _symlink_component(target, rel_dir)
        except OSError as exc:
            raise _manifest_error(
                f"tidak bisa memeriksa direktori {rel_dir}: {exc}"
            ) from exc
        if symlink is not None:
            raise _manifest_error(
                f"direktori manifest adalah symlink: {rel_dir} ({symlink})"
            )
        candidate = target.joinpath(*rel_dir.split("/"))
        try:
            if not _is_within(candidate.resolve(strict=False), target):
                raise _manifest_error(f"direktori keluar dari target: {rel_dir}")
            candidate_st = candidate.lstat()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise _manifest_error(
                f"tidak bisa memeriksa direktori {rel_dir}: {exc}"
            ) from exc
        else:
            if not stat.S_ISDIR(candidate_st.st_mode):
                raise _manifest_error(
                    f"direktori manifest bukan direktori: {rel_dir}"
                )
        dirs.append(rel_dir)

    backup_id_raw = payload.get("id")
    backup_id = backup_id_raw if isinstance(backup_id_raw, str) else directory.name
    created_raw = payload.get("created")
    created = created_raw if isinstance(created_raw, str) else ""
    patch_file_raw = payload.get("patch_file")
    patch_file = patch_file_raw if isinstance(patch_file_raw, str) else None
    patch_version_raw = payload.get("patch_version")
    patch_version = (
        patch_version_raw
        if isinstance(patch_version_raw, int) and not isinstance(patch_version_raw, bool)
        else None
    )
    tool_version_raw = payload.get("tool_version")
    tool_version = tool_version_raw if isinstance(tool_version_raw, str) else None
    layout_raw = payload.get("layout")
    layout = layout_raw if isinstance(layout_raw, str) else (
        "project" if original_dir_rel is not None else "legacy"
    )
    return BackupManifest(
        root=backup_root,
        target=target,
        entries=entries,
        dirs=dirs,
        legacy=legacy,
        backup_id=backup_id,
        created=created,
        patch_file=patch_file,
        patch_version=patch_version,
        layout=layout,
        tool_version=tool_version,
    )


# ---------------------------------------------------------------------------
# Penyimpanan backup portabel: <root>/.pypatch-backup/backup_NNN/
# ---------------------------------------------------------------------------

def _default_backup_root() -> Path:
    env = os.environ.get("PYPATCH_BACKUP_DIR")
    if env:
        return Path(env).expanduser()
    return Path.cwd() / BACKUP_DIR_NAME


def _ensure_backup_root(root: Path | str) -> Path:
    path = Path(root)
    if os.path.lexists(str(path)):
        try:
            st = path.lstat()
        except OSError as exc:
            raise BackupError(f"Tidak bisa memeriksa direktori backup {path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise BackupError(f"Direktori backup tidak boleh symlink: {path}")
        if not stat.S_ISDIR(st.st_mode):
            raise BackupError(f"Direktori backup bukan direktori: {path}")
        return path
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BackupError(f"Tidak bisa membuat direktori backup {path}: {exc}") from exc
    return path


def _backup_dirs(root: Path | str) -> list[Path]:
    path = Path(root)
    if not os.path.lexists(str(path)):
        return []
    try:
        st = path.lstat()
    except OSError as exc:
        raise BackupError(f"Tidak bisa memeriksa direktori backup {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise BackupError(f"Direktori backup tidak boleh symlink: {path}")
    if not stat.S_ISDIR(st.st_mode):
        return []
    result: list[Path] = []
    try:
        children = list(path.iterdir())
    except OSError as exc:
        raise BackupError(f"Tidak bisa membaca direktori backup {path}: {exc}") from exc
    for child in children:
        if not re.fullmatch(r"backup_\d+", child.name):
            continue
        try:
            cst = child.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(cst.st_mode) or not stat.S_ISDIR(cst.st_mode):
            continue
        result.append(child)
    return sorted(result, key=lambda item: (int(item.name.split("_")[1]), item.name))


def _allocate_backup_dir(root: Path | str) -> Path:
    root_path = _ensure_backup_root(root)
    numbers = []
    for directory in _backup_dirs(root_path):
        try:
            numbers.append(int(directory.name.split("_")[1]))
        except (IndexError, ValueError):
            continue
    number = max(numbers, default=0) + 1
    for _ in range(10000):
        candidate = root_path / f"backup_{number:03d}"
        try:
            candidate.mkdir()
        except FileExistsError:
            number += 1
            continue
        except OSError as exc:
            raise BackupError(f"Tidak bisa membuat direktori backup: {exc}") from exc
        return candidate
    raise BackupError("Tidak bisa mengalokasikan ID backup baru")


def create_project_backup(
    plan: Plan,
    *,
    patch_file: Path | str | None = None,
    patch_version: int = 1,
    backup_root: Path | str | None = None,
) -> Path:
    """Buat backup di <backup_root>/backup_NNN tanpa menimpa backup lain."""
    root = Path(backup_root) if backup_root is not None else _default_backup_root()
    directory = _allocate_backup_dir(root)
    backup_id = directory.name
    token = _ACTIVE_TRUSTED_ROOT.set(directory)
    try:
        originals = directory / BACKUP_ORIGINALS_DIR
        originals.mkdir()
        files: list[dict[str, object]] = []
        for change in plan.changes:
            entry: dict[str, object] = {
                "path": change.rel_path,
                "existed": change.before is not None,
                "after_exists": change.after is not None,
            }
            if change.after is not None:
                entry.update(
                    {
                        "after_sha256": hashlib.sha256(change.after).hexdigest(),
                        "after_size": len(change.after),
                    }
                )
            if change.before is not None:
                digest = hashlib.sha256(change.before).hexdigest()
                original_rel = f"{BACKUP_ORIGINALS_DIR}/{change.rel_path}"
                entry.update(
                    {
                        "sha256": digest,
                        "size": len(change.before),
                        "mode": change.before_mode,
                        "original": original_rel,
                    }
                )
                destination = directory.joinpath(*original_rel.split("/"))
                _atomic_write_bytes(destination, change.before, 0o600)
                stored = _read_bytes_no_follow(destination, root=directory)
                if hashlib.sha256(stored).hexdigest() != digest:
                    raise BackupError(
                        f"backup tidak konsisten untuk {change.rel_path}"
                    )
            files.append(entry)

        manifest = {
            "format": BACKUP_FORMAT,
            "version": BACKUP_VERSION,
            "layout": "project",
            "id": backup_id,
            "tool_version": __version__,
            "created": datetime.now(UTC).isoformat(),
            "patch_file": str(patch_file) if patch_file is not None else None,
            "patch_version": int(patch_version),
            "target": str(plan.root),
            "original_dir": BACKUP_ORIGINALS_DIR,
            "dirs": list(plan.created_dirs),
            "files": files,
            "undo": {
                "target": str(plan.root),
                "dirs": list(plan.created_dirs),
            },
        }
        payload = json.dumps(manifest, indent=2, ensure_ascii=True).encode("utf-8")
        _atomic_write_bytes(directory / BACKUP_MARKER, payload, 0o600)
        return directory
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    finally:
        _ACTIVE_TRUSTED_ROOT.reset(token)


def list_backups(root: Path | str | None = None) -> list[dict[str, object]]:
    root_path = Path(root) if root is not None else _default_backup_root()
    result: list[dict[str, object]] = []
    for directory in _backup_dirs(root_path):
        record: dict[str, object] = {
            "id": directory.name,
            "path": directory,
            "valid": True,
            "error": None,
            "manifest": None,
            "created": "",
            "target": None,
            "files": 0,
            "patch_file": None,
            "patch_version": None,
        }
        try:
            manifest = load_backup(directory)
        except BackupError as exc:
            record["valid"] = False
            record["error"] = str(exc)
        else:
            record.update(
                {
                    "manifest": manifest,
                    "created": manifest.created,
                    "target": manifest.target,
                    "files": len(manifest.entries),
                    "patch_file": manifest.patch_file,
                    "patch_version": manifest.patch_version,
                }
            )
        result.append(record)
    return result


def resolve_backup_ref(
    ref: str | Path | None = None, root: Path | str | None = None
) -> Path:
    """Resolusi path backup, ID (``backup_001``/``1``), atau ``latest``.

    ID polos selalu dicari di dalam direktori backup terlebih dahulu sehingga
    direktori lokal bernama sama tidak dapat menimpa/membajak ID. Path
    eksplisit (absolut, mengandung pemisah, atau diawali ``.``) tetap didukung
    untuk kompatibilitas ``undo <backup_path>``.
    """
    root_path = Path(root) if root is not None else _default_backup_root()
    if ref is None or str(ref).strip().lower() == "latest":
        dirs = _backup_dirs(root_path)
        if not dirs:
            raise BackupError(f"Tidak ada backup di {root_path}")
        return dirs[-1]

    text = str(ref)
    if text.startswith("backup_"):
        names = [text]
        suffix = text[len("backup_"):]
        if suffix.isdigit():
            padded = f"backup_{int(suffix):03d}"
            if padded != text:
                names.append(padded)
    elif text.isdigit():
        names = [f"backup_{int(text):03d}", f"backup_{text}"]
    else:
        names = []
    if names:
        for name in names:
            target = root_path / name
            if os.path.lexists(str(target)):
                return target
        candidate = Path(text)
        if os.path.lexists(str(candidate)):
            return candidate
        raise BackupError(f"Backup tidak ditemukan: {text}")

    candidate = Path(text)
    explicit_path = (
        candidate.is_absolute()
        or any(sep in text for sep in ("/", "\\"))
        or text.startswith(".")
    )
    if explicit_path:
        if candidate.exists():
            return candidate
        raise BackupError(f"Backup tidak ditemukan: {text}")

    target = root_path / text
    if os.path.lexists(str(target)):
        return target
    if candidate.exists():
        return candidate
    raise BackupError(f"Backup tidak ditemukan: {text}")


def _resolve_managed_backup(
    ref: str | Path | None, root: Path | str | None = None
) -> Path:
    """Resolusi ketat untuk subperintah backup: harus berada di dalam root."""
    root_path = Path(root) if root is not None else _default_backup_root()
    target = resolve_backup_ref(ref, root_path)
    try:
        root_st = root_path.lstat()
    except OSError as exc:
        raise BackupError(f"Direktori backup tidak ditemukan: {root_path}") from exc
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise BackupError(f"Direktori backup tidak aman: {root_path}")
    if not re.fullmatch(r"backup_\d+", target.name):
        raise BackupError(f"Backup tidak ditemukan: {ref}")
    try:
        target_st = target.lstat()
    except OSError as exc:
        raise BackupError(f"Backup tidak ditemukan: {ref}") from exc
    if stat.S_ISLNK(target_st.st_mode):
        raise BackupError(f"Backup adalah symlink: {target.name}")
    if not stat.S_ISDIR(target_st.st_mode):
        raise BackupError(f"Backup bukan direktori: {target.name}")
    try:
        root_resolved = root_path.resolve(strict=True)
        target_resolved = target.resolve(strict=True)
    except OSError as exc:
        raise BackupError(f"Tidak bisa me-resolve backup: {exc}") from exc
    if (
        _same_path(target_resolved, root_resolved)
        or not _is_within(target_resolved, root_resolved)
        or not _same_path(target_resolved.parent, root_resolved)
    ):
        raise BackupError(
            f"Backup berada di luar direktori backup yang diizinkan: {ref}"
        )
    return target


def verify_backup(
    backup_dir: Path | str, *, trusted_target: Path | str | None = None
) -> BackupManifest:
    """Muat ulang dan verifikasi manifest, keberadaan file, SHA-256, ukuran."""
    return load_backup(backup_dir, trusted_target=trusted_target)


def format_backup_info(manifest: BackupManifest) -> str:
    lines = [
        f"ID          : {manifest.backup_id or manifest.root.name}",
        f"Path        : {manifest.root}",
        f"Dibuat      : {manifest.created or '(tidak tercatat)'}",
        f"Tool        : {manifest.tool_version or '(tidak tercatat)'}",
        f"Target      : {manifest.target}",
        f"Patch       : {manifest.patch_file or '(tidak tercatat)'}",
        f"Versi patch : {manifest.patch_version if manifest.patch_version is not None else '(tidak tercatat)'}",
        f"Layout      : {manifest.layout}",
        f"Direktori   : {len(manifest.dirs)}",
        f"File        : {len(manifest.entries)}",
    ]
    for entry in manifest.entries:
        state = []
        if entry.existed:
            original_size = len(entry.data) if entry.data is not None else 0
            state.append(f"asli {original_size} byte")
            if entry.mode is not None:
                state.append(f"mode {entry.mode:o}")
        else:
            state.append("baru dibuat")
        if entry.after_exists is not None:
            state.append("pasca-apply ada" if entry.after_exists else "pasca-apply dihapus")
        lines.append(f"  - {entry.rel_path} ({', '.join(state)})")
    return "\n".join(lines)


def undo_plan_summary(
    manifest: BackupManifest,
    current_states: list[bytes | None],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Ringkas file yang akan dipulihkan/dihapus, konflik, dan tak-ada data."""
    restore: list[str] = []
    remove: list[str] = []
    conflicts: list[str] = []
    unrestorable: list[str] = []
    for entry, current in zip(manifest.entries, current_states):
        if entry.existed and entry.data is None:
            unrestorable.append(entry.rel_path)
        elif entry.existed:
            restore.append(entry.rel_path)
        else:
            remove.append(entry.rel_path)
        if entry.after_exists is not None:
            if entry.after_exists:
                matches = (
                    current is not None
                    and entry.after_sha256 is not None
                    and entry.after_size is not None
                    and len(current) == entry.after_size
                    and hmac.compare_digest(
                        hashlib.sha256(current).hexdigest(), entry.after_sha256
                    )
                )
            else:
                matches = current is None
            if not matches:
                conflicts.append(entry.rel_path)
    return restore, remove, conflicts, unrestorable


def _zip_safe_name(name: str) -> str | None:
    if not isinstance(name, str) or not name or "\x00" in name:
        return None
    if any(ord(ch) < 32 for ch in name) or "\\" in name:
        return None
    raw = name.removesuffix("/")
    if not raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        return None
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    try:
        return normalize_patch_path(raw, label="arsip")
    except PatchSyntaxError:
        return None


def export_backup(
    backup_dir: Path | str,
    output: Path | str,
    *,
    force: bool = False,
) -> Path:
    """Ekspor backup ke ZIP portabel (manifest + original_files), terverifikasi."""
    manifest = load_backup(backup_dir)
    output_path = Path(output)
    try:
        output_resolved = output_path.resolve(strict=False)
        backup_resolved = manifest.root.resolve(strict=True)
    except OSError as exc:
        raise BackupError(f"Tidak bisa memeriksa path output: {exc}") from exc
    if _same_path(output_resolved, backup_resolved) or _is_within(
        output_resolved, backup_resolved
    ):
        raise BackupError(
            "Output ekspor tidak boleh berada di dalam direktori backup "
            f"sumber: {output_path}"
        )
    if os.path.lexists(str(output_path)):
        if output_path.is_dir():
            raise BackupError(f"Output adalah direktori: {output_path}")
        if not force:
            raise BackupError(
                f"Output sudah ada: {output_path}; gunakan --force untuk menimpanya"
            )
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BackupError(f"Tidak bisa membuat direktori output: {exc}") from exc

    files_payload: list[dict[str, object]] = []
    temporary: str | None = None
    try:
        fd, temporary = tempfile.mkstemp(
            prefix=".pypatch_export_", dir=str(output_path.parent)
        )
        os.close(fd)
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
            for entry in manifest.entries:
                item: dict[str, object] = {
                    "path": entry.rel_path,
                    "existed": entry.existed,
                }
                if entry.existed:
                    if entry.data is None:
                        raise BackupError(f"Data backup hilang untuk {entry.rel_path}")
                    arcname = f"{BACKUP_ORIGINALS_DIR}/{entry.rel_path}"
                    item.update(
                        {
                            "sha256": hashlib.sha256(entry.data).hexdigest(),
                            "size": len(entry.data),
                            "mode": entry.mode if entry.mode is not None else 0o644,
                            "original": arcname,
                        }
                    )
                    archive.writestr(arcname, entry.data)
                if entry.after_exists is not None:
                    item["after_exists"] = entry.after_exists
                    if entry.after_exists:
                        if entry.after_sha256 is None or entry.after_size is None:
                            raise BackupError(
                                f"Metadata pasca-apply tidak lengkap untuk {entry.rel_path}"
                            )
                        item["after_sha256"] = entry.after_sha256
                        item["after_size"] = entry.after_size
                files_payload.append(item)
            has_after_state = all(
                entry.after_exists is not None for entry in manifest.entries
            )
            payload = {
                "format": BACKUP_FORMAT,
                "version": BACKUP_VERSION if has_after_state else 2,
                "layout": "project",
                "id": manifest.backup_id or manifest.root.name,
                "tool_version": manifest.tool_version or __version__,
                "created": manifest.created or datetime.now(UTC).isoformat(),
                "patch_file": manifest.patch_file,
                "patch_version": manifest.patch_version,
                "target": str(manifest.target),
                "original_dir": BACKUP_ORIGINALS_DIR,
                "dirs": list(manifest.dirs),
                "undo": {
                    "target": str(manifest.target),
                    "dirs": list(manifest.dirs),
                },
                "files": files_payload,
            }
            archive.writestr(
                BACKUP_MARKER,
                json.dumps(payload, indent=2, ensure_ascii=True),
            )
        if force:
            os.replace(temporary, output_path)
            temporary = None
        else:
            try:
                os.link(temporary, output_path)
            except FileExistsError as exc:
                raise BackupError(
                    f"Output sudah ada: {output_path}; gunakan --force untuk menimpanya"
                ) from exc
            os.unlink(temporary)
            temporary = None
    except BackupError:
        raise
    except OSError as exc:
        raise BackupError(f"Gagal mengekspor backup: {exc}") from exc
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    return output_path


def _extract_zip_entry(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    destination: Path,
    *,
    max_bytes: int,
    streamed_total: list[int],
    total_limit: int,
) -> int:
    """Stream satu entri ZIP ke file sementara, batasi byte aktual, lalu rename."""
    fd = -1
    tmp_name = ""
    written = 0
    try:
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise BackupError(
                f"Tidak bisa membuat direktori untuk {info.filename!r}: {exc}"
            ) from exc
        fd, tmp_path = _create_temp_path(destination.parent, 0o600)
        tmp_name = str(tmp_path)
        with os.fdopen(fd, "wb") as out:
            fd = -1
            with archive.open(info, "r") as source:
                while True:
                    chunk = source.read(_ZIP_CHUNK_SIZE)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise BackupError(
                            f"Entri arsip terlalu besar (>{max_bytes} byte): "
                            f"{info.filename!r}"
                        )
                    streamed_total[0] += len(chunk)
                    if streamed_total[0] > total_limit:
                        raise BackupError(
                            "Total ukuran arsip hasil dekompresi melebihi batas "
                            f"{total_limit} byte"
                        )
                    out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        # File sementara sudah dibuat dengan mode 0o600 (lihat
        # _create_temp_path), sehingga chmod tambahan tidak diperlukan.
        os.replace(tmp_name, destination)
        tmp_name = ""
        return written
    except BackupError:
        raise
    except Exception as exc:
        raise BackupError(
            f"Gagal mengekstrak {info.filename!r}: {exc}"
        ) from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def import_backup(
    archive_path: Path | str,
    *,
    backup_root: Path | str | None = None,
) -> Path:
    """Impor ZIP backup sebagai ID baru secara atomik; tidak mengubah sumber.

    Seluruh metadata ZIP (path aman, duplikat, symlink, enkripsi, jumlah entri,
    dan batas ukuran) divalidasi sebelum ekstraksi. Dekompresi dialirkan ke
    file sementara sambil menghitung byte aktual; kegagalan membatalkan dan
    membersihkan direktori sementara.
    """
    archive_file = Path(archive_path)
    try:
        archive_st = archive_file.lstat()
    except FileNotFoundError as exc:
        raise BackupError(f"Arsip backup tidak ditemukan: {archive_file}") from exc
    except OSError as exc:
        raise BackupError(f"Tidak bisa memeriksa arsip backup: {exc}") from exc
    if stat.S_ISLNK(archive_st.st_mode):
        raise BackupError(f"Arsip backup adalah symlink: {archive_file}")
    if not stat.S_ISREG(archive_st.st_mode):
        raise BackupError(f"Arsip backup bukan file: {archive_file}")
    if archive_st.st_size > MAX_BACKUP_IMPORT_ARCHIVE_BYTES:
        raise BackupError(
            f"Arsip backup terlalu besar (>{MAX_BACKUP_IMPORT_ARCHIVE_BYTES} byte)"
        )
    root = Path(backup_root) if backup_root is not None else _default_backup_root()
    _ensure_backup_root(root)
    try:
        archive = zipfile.ZipFile(archive_file, "r")
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise BackupError(f"Arsip backup rusak atau bukan ZIP valid: {exc}") from exc

    temporary: Path | None = None
    try:
        with archive:
            infos = archive.infolist()
            if len(infos) > MAX_BACKUP_IMPORT_ENTRIES:
                raise BackupError(
                    "Arsip berisi terlalu banyak entri "
                    f"(>{MAX_BACKUP_IMPORT_ENTRIES})"
                )
            manifest_limit = min(
                MAX_BACKUP_IMPORT_MANIFEST_BYTES, MAX_BACKUP_MANIFEST_BYTES
            )
            planned: list[tuple[zipfile.ZipInfo, str, bool, bool]] = []
            seen: set[str] = set()
            has_manifest = False
            total_declared = 0
            for info in infos:
                safe = _zip_safe_name(info.filename)
                if safe is None:
                    raise BackupError(
                        f"Arsip berisi path tidak aman: {info.filename!r}"
                    )
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise BackupError(f"Arsip berisi symlink: {info.filename!r}")
                if info.flag_bits & 0x1:
                    raise BackupError(
                        f"Arsip berisi entri terenkripsi: {info.filename!r}"
                    )
                key = os.path.normcase(safe)
                is_manifest = safe == BACKUP_MARKER
                if is_manifest:
                    if key in seen:
                        raise BackupError("Arsip berisi manifest ganda")
                    seen.add(key)
                    has_manifest = True
                    is_dir = False
                    entry_limit: int | None = manifest_limit
                else:
                    is_dir = (
                        info.is_dir()
                        or info.filename.endswith("/")
                        or stat.S_ISDIR(mode)
                    )
                    entry_limit = None if is_dir else MAX_BACKUP_IMPORT_FILE_BYTES
                    if not is_dir:
                        if key in seen:
                            raise BackupError(f"Arsip berisi file ganda: {safe}")
                        seen.add(key)

                if info.file_size < 0:
                    raise BackupError(
                        f"Ukuran entri arsip tidak valid: {info.filename!r}"
                    )
                total_declared += info.file_size
                if total_declared > MAX_BACKUP_IMPORT_TOTAL_BYTES:
                    raise BackupError(
                        "Total ukuran arsip melebihi batas "
                        f"{MAX_BACKUP_IMPORT_TOTAL_BYTES} byte"
                    )
                if entry_limit is not None and info.file_size > entry_limit:
                    raise BackupError(
                        f"Entri arsip terlalu besar (>{entry_limit} byte): "
                        f"{info.filename!r}"
                    )
                planned.append((info, safe, is_dir, is_manifest))

            if not has_manifest:
                raise BackupError("Arsip backup tidak memiliki manifest.json")
            temporary = Path(tempfile.mkdtemp(prefix=".import_", dir=str(root)))
            streamed_total = [0]
            for info, safe, is_dir, is_manifest in planned:
                if is_manifest:
                    _extract_zip_entry(
                        archive,
                        info,
                        temporary / BACKUP_MARKER,
                        max_bytes=manifest_limit,
                        streamed_total=streamed_total,
                        total_limit=MAX_BACKUP_IMPORT_TOTAL_BYTES,
                    )
                    continue
                destination = temporary.joinpath(*safe.split("/"))
                if is_dir:
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                _extract_zip_entry(
                    archive,
                    info,
                    destination,
                    max_bytes=MAX_BACKUP_IMPORT_FILE_BYTES,
                    streamed_total=streamed_total,
                    total_limit=MAX_BACKUP_IMPORT_TOTAL_BYTES,
                )
        if temporary is None:
            raise BackupError("Arsip backup tidak memiliki manifest.json")
        manifest = load_backup(temporary)
        if manifest.target is None or manifest.root is None:
            raise BackupError("Manifest hasil impor tidak lengkap")

        marker = temporary / BACKUP_MARKER
        payload = json.loads(
            _read_bytes_no_follow(marker, root=temporary).decode("utf-8")
        )
        payload["id"] = ""
        numbers = [
            int(item.name.split("_")[1])
            for item in _backup_dirs(root)
            if item.name.split("_")[1].isdigit()
        ]
        number = max(numbers, default=0) + 1
        for _ in range(10000):
            candidate = root / f"backup_{number:03d}"
            if os.path.lexists(str(candidate)):
                number += 1
                continue
            payload["id"] = candidate.name
            marker_payload = json.dumps(
                payload, indent=2, ensure_ascii=True
            ).encode("utf-8")
            with _trusted_root_scope(temporary):
                _atomic_write_bytes(marker, marker_payload, 0o600)
            try:
                os.rename(temporary, candidate)
            except OSError as exc:
                if os.path.lexists(str(candidate)):
                    number += 1
                    continue
                raise BackupError(f"Gagal memasang backup impor: {exc}") from exc
            temporary = None
            return candidate
        raise BackupError("Tidak bisa mengalokasikan ID backup untuk hasil impor")
    except BackupError:
        raise
    except (OSError, json.JSONDecodeError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise BackupError(f"Gagal mengimpor backup: {exc}") from exc
    finally:
        if temporary is not None and temporary.exists():
            shutil.rmtree(temporary, ignore_errors=True)


def _validate_removable_backup(root: Path, directory: Path) -> Path:
    root = Path(root)
    try:
        root_st = root.lstat()
    except FileNotFoundError as exc:
        raise BackupError(f"Direktori backup tidak ditemukan: {root}") from exc
    except OSError as exc:
        raise BackupError(f"Tidak bisa memeriksa direktori backup: {exc}") from exc
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise BackupError("Direktori backup tidak aman untuk dihapus")
    if not os.path.lexists(str(directory)):
        raise BackupError(f"Backup tidak ditemukan: {directory.name}")
    try:
        dir_st = directory.lstat()
    except OSError as exc:
        raise BackupError(f"Tidak bisa memeriksa backup {directory.name}: {exc}") from exc
    if stat.S_ISLNK(dir_st.st_mode):
        raise BackupError(f"Backup adalah symlink dan tidak boleh dihapus: {directory.name}")
    if not stat.S_ISDIR(dir_st.st_mode):
        raise BackupError(f"Backup bukan direktori: {directory.name}")
    if not re.fullmatch(r"backup_\d+", directory.name):
        raise BackupError(f"Nama direktori backup tidak valid: {directory.name}")
    root_abs = root.resolve()
    try:
        resolved = directory.resolve(strict=True)
    except OSError as exc:
        raise BackupError(f"Tidak bisa me-resolve backup: {exc}") from exc
    if (
        _same_path(resolved, root_abs)
        or not _is_within(resolved, root_abs)
        or not _same_path(resolved.parent, root_abs)
    ):
        raise BackupError(
            f"Backup berada di luar direktori backup yang diizinkan: {directory}"
        )
    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        for name in [*dirnames, *filenames]:
            entry = Path(dirpath) / name
            try:
                est = entry.lstat()
            except OSError as exc:
                raise BackupError(f"Tidak bisa memeriksa isi backup: {exc}") from exc
            if stat.S_ISLNK(est.st_mode):
                raise BackupError(
                    f"Backup mengandung symlink dan tidak aman dihapus: {entry.name}"
                )
    return resolved


def remove_backups(
    root: Path | str,
    refs: list[str | Path],
    *,
    yes: bool = False,
) -> int:
    """Hapus backup terpilih tanpa menyentuh file proyek."""
    root_path = Path(root)
    targets: list[Path] = []
    for ref in refs:
        target = resolve_backup_ref(ref, root_path)
        validated = _validate_removable_backup(root_path, target)
        try:
            key = _path_key(validated)
        except OSError:
            key = str(validated)
        if any(_path_key(item) == key for item in targets):
            continue
        targets.append(validated)
    if not targets:
        print("Tidak ada backup untuk dihapus.")
        return 0
    if not yes:
        names = ", ".join(item.name for item in targets)
        try:
            answer = input(
                f"Hapus {len(targets)} backup ({names})? [y/N] "
            ).strip().lower()
        except (EOFError, OSError, KeyboardInterrupt):
            print("\nDibatalkan; tidak ada backup yang dihapus.")
            return 0
        if answer not in ("y", "yes"):
            print("Dibatalkan; tidak ada backup yang dihapus.")
            return 0
    removed: list[str] = []
    for target in targets:
        try:
            shutil.rmtree(target)
        except OSError as exc:
            raise BackupError(f"Gagal menghapus backup {target.name}: {exc}") from exc
        removed.append(target.name)
        print(f"  🗑️  dihapus: {target.name}")
    remaining = len(_backup_dirs(root_path))
    print(f"Backup dihapus: {len(removed)}; sisa backup: {remaining}")
    return len(removed)


def _undo_destination(target_root: Path, rel: str) -> Path:
    """Validasi ulang path tujuan undo (parent symlink, tipe, containment)."""
    try:
        return _resolve_target(target_root, rel)
    except PatchApplyError as exc:
        raise BackupError(f"{rel}: {exc}") from exc


def undo_backup(
    backup_dir: Path | str,
    cleanup: bool = False,
    *,
    force: bool = False,
    dry_run: bool = False,
    trusted_target: Path | str | None = None,
) -> int:
    manifest = load_backup(
        backup_dir,
        trusted_target=trusted_target,
        strict_originals=not dry_run,
    )
    directory = manifest.root
    target = manifest.target

    if cleanup and (_same_path(directory, target) or _is_within(target, directory)):
        raise BackupError(
            "Menolak --cleanup: direktori backup adalah target atau induknya"
        )

    try:
        target_exists = bool(
            os.path.lexists(str(target)) and target.is_dir()
        )
    except OSError as exc:
        raise BackupError(f"Tidak bisa memeriksa target {target}: {exc}") from exc

    # Snapshot kondisi saat ini untuk rollback undo.
    snapshots: list[tuple[Path, bytes | None, int | None]] = []
    targets: list[tuple[BackupEntry, Path]] = []
    current_states: list[bytes | None] = []
    for entry in manifest.entries:
        destination = _undo_destination(target, entry.rel_path)
        if os.path.lexists(str(destination)):
            try:
                st = destination.lstat()
            except OSError as exc:
                raise BackupError(f"Tidak bisa memeriksa {entry.rel_path}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise BackupError(f"Target adalah symlink: {entry.rel_path}")
            if not stat.S_ISREG(st.st_mode):
                raise BackupError(f"Target bukan file regular: {entry.rel_path}")
            try:
                data = _read_bytes_no_follow(destination, root=target)
            except OSError as exc:
                raise BackupError(f"Tidak bisa membaca {entry.rel_path}: {exc}") from exc
            snapshots.append((destination, data, stat.S_IMODE(st.st_mode)))
        else:
            data = None
            snapshots.append((destination, None, None))
        current_states.append(data)
        targets.append((entry, destination))

    # Deteksi konflik terhadap state pasca-apply. Jika direktori target hilang
    # seluruhnya, tidak ada modifikasi pengguna yang bisa tertimpa; undo
    # dianggap pemulihan bencana dan konflik dilewati.
    conflicts: list[str] = []
    if target_exists:
        for entry, current in zip(manifest.entries, current_states):
            if entry.after_exists is None:
                continue
            if entry.after_exists:
                matches = (
                    current is not None
                    and entry.after_sha256 is not None
                    and entry.after_size is not None
                    and len(current) == entry.after_size
                    and hmac.compare_digest(
                        hashlib.sha256(current).hexdigest(),
                        entry.after_sha256,
                    )
                )
            else:
                matches = current is None
            if not matches:
                conflicts.append(entry.rel_path)

    restore, remove, _summary_conflicts, unrestorable = undo_plan_summary(
        manifest, current_states
    )
    if not target_exists:
        # Selaras dengan eksekusi undo: jika direktori target hilang seluruhnya,
        # tidak ada perubahan pengguna yang dapat dikonflikkan.
        conflicts = []
    print(
        c(
            f"📋 Undo {manifest.backup_id or directory.name} "
            f"(target: {target})",
            C.BOLD,
        )
    )
    report_stream = sys.stdout if dry_run else sys.stderr
    for entry, current in zip(manifest.entries, current_states):
        if entry.existed:
            if entry.data is None:
                action = "TIDAK DAPAT DIPULIHKAN (data backup hilang/rusak)"
            else:
                action = "pulihkan"
            now_state = (
                f"{len(current)} byte" if current is not None else "tidak ada"
            )
            if entry.data is not None:
                status = f"sekarang {now_state} -> backup {len(entry.data)} byte"
            else:
                status = f"sekarang {now_state}"
        else:
            action = "hapus (file baru)"
            status = f"{len(current)} byte" if current is not None else "sudah tidak ada"
        print(f"  - {entry.rel_path}: {action} [{status}]")
    if conflicts:
        print(
            c(
                "\u26a0\ufe0f  Konflik: " + ", ".join(conflicts),
                C.YELLOW,
                report_stream,
            ),
            file=report_stream,
        )
    if unrestorable:
        print(
            c(
                "\u26a0\ufe0f  Tidak dapat dipulihkan (data backup hilang): "
                + ", ".join(unrestorable),
                C.YELLOW,
                report_stream,
            ),
            file=report_stream,
        )
    if dry_run:
        print(
            f"  Ringkasan: {len(restore)} dipulihkan, {len(remove)} dihapus, "
            f"{len(conflicts)} konflik, {len(unrestorable)} tak dapat dipulihkan."
        )
        if conflicts and not force:
            print(
                c(
                    "  Konflik akan memblokir undo; gunakan --force untuk menimpa.",
                    C.YELLOW,
                )
            )
        print(c("\u2705 Dry-run undo selesai (tidak ada file diubah).", C.GREEN))
        return 0

    if unrestorable:
        raise BackupError(
            "Undo tidak dapat dijalankan; data backup hilang/rusak untuk: "
            + ", ".join(unrestorable)
        )
    if conflicts and not force:
        raise BackupError(
            "Konflik undo: file berikut tidak sesuai state pasca-apply "
            f"(mungkin diubah setelah patch): {', '.join(conflicts)}. "
            "Gunakan --force untuk menimpanya."
        )
    if conflicts:
        print(
            c(
                "⚠️  --force: menimpa perubahan pada " + ", ".join(conflicts),
                C.YELLOW,
                sys.stderr,
            ),
            file=sys.stderr,
        )

    with _trusted_root_scope(target):
        try:
            # Hapus file yang dulu baru dibuat, dari yang paling dalam.
            for entry, _destination in sorted(
                targets, key=lambda pair: _path_depth(pair[0].rel_path), reverse=True
            ):
                if entry.existed:
                    continue
                destination = _undo_destination(target, entry.rel_path)
                if os.path.lexists(str(destination)):
                    _unlink_path(destination, root=target)
                    print(f"  ↩ removed {entry.rel_path}")

            # Restore file lama, dari yang paling dangkal.
            for entry, _destination in sorted(
                targets, key=lambda pair: _path_depth(pair[0].rel_path)
            ):
                if not entry.existed:
                    continue
                if entry.data is None:
                    raise BackupError(f"Data backup hilang untuk {entry.rel_path}")
                destination = _undo_destination(target, entry.rel_path)
                _atomic_write_bytes(destination, entry.data, entry.mode)
                print(f"  ↩ restored {entry.rel_path}")

            _remove_empty_dirs(target, manifest.dirs)
        except BaseException as exc:
            rollback_errors: list[str] = []
            for destination, data, mode in reversed(snapshots):
                try:
                    if data is None:
                        if os.path.lexists(str(destination)):
                            _unlink_path(destination, root=target)
                    else:
                        _atomic_write_bytes(destination, data, mode)
                except (OSError, PyPatchError) as rollback_exc:
                    rollback_errors.append(f"{destination}: {rollback_exc}")

            detail = (
                "perubahan undo dibatalkan"
                if not rollback_errors
                else "rollback undo TIDAK lengkap: " + "; ".join(rollback_errors)
            )
            if not isinstance(exc, Exception):
                print(c(f"❌ Undo gagal; {detail}.", C.RED, sys.stderr), file=sys.stderr)
                raise
            raise BackupError(f"{exc}; {detail}") from exc

    if manifest.legacy:
        print(
            c("⚠️  Manifest backup lama tanpa checksum; verifikasi dilewati.", C.YELLOW, sys.stderr),
            file=sys.stderr,
        )
    elif any(entry.after_exists is None for entry in manifest.entries):
        print(
            c(
                "⚠️  Manifest backup tanpa metadata state pasca-apply; "
                "konflik undo tidak dapat diverifikasi.",
                C.YELLOW,
                sys.stderr,
            ),
            file=sys.stderr,
        )

    if cleanup:
        try:
            shutil.rmtree(directory)
        except OSError as exc:
            raise BackupError(f"Undo berhasil tetapi gagal menghapus backup: {exc}") from exc
        print(c("✅ Undo selesai; direktori backup dihapus.", C.GREEN))
    else:
        print(c("✅ Undo selesai.", C.GREEN))
        print(c(f"💡 Backup tetap disimpan: {directory}", C.DIM))
    return 0
# ---------------------------------------------------------------------------
# Preview & interactive
# ---------------------------------------------------------------------------

def render_block(block: FileBlock) -> str:
    icon = {"modify": "📝", "new": "🆕", "delete": "🗑️"}[block.mode]
    header = f"  {icon} {c(block.mode.upper(), C.BOLD)} {block.path}"
    stats = f" {c('+' + str(block.adds), C.GREEN)} {c('-' + str(block.dels), C.RED)}"
    out = [header + stats]
    for op in block.ops:
        if op.kind == "del":
            out.append(c(f"      {op.line_no}- {op.text}", C.RED))
        elif op.kind == "del_blank":
            out.append(c(f"      {op.line_no}--", C.RED))
        elif op.kind == "add":
            out.append(c(f"      {op.line_no}+ {op.text}", C.GREEN))
        elif op.kind == "add_blank":
            out.append(c(f"      {op.line_no}+", C.GREEN))
    return "\n".join(out)


def interactive_select(patch: PyPatch) -> PyPatch:
    """Tanya user blok mana yang mau diterapkan."""
    selected = PyPatch(raw=patch.raw, version=patch.version)
    for idx, block in enumerate(patch.blocks):
        print()
        print(render_block(block))
        while True:
            try:
                ans = input(c("  Terapkan blok ini? [y/n/a/q] ", C.YELLOW)).strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\nDibatalkan.", file=sys.stderr)
                return selected
            if ans in ("y", "yes"):
                selected.blocks.append(block)
                break
            if ans in ("n", "no"):
                break
            if ans in ("a", "all"):
                selected.blocks.append(block)
                selected.blocks.extend(patch.blocks[idx + 1:])
                return selected
            if ans in ("q", "quit"):
                return selected
            print("  Jawab y/n/a/q")
    return selected


# ---------------------------------------------------------------------------
# Konverter: .pypatch -> unified diff
# ---------------------------------------------------------------------------

def _quote_diff_path(path: str) -> str:
    """Quote path mengikuti gaya C yang dipahami Git.

    Git membungkus path dalam tanda kutip jika mengandung spasi, tanda kutip,
    backslash, atau karakter kontrol, dan memakai escape C/oktal.
    """
    needs_quote = any(
        ord(ch) < 32 or ord(ch) == 127 or ch in '"\\' for ch in path
    )
    if not needs_quote:
        return path

    common = {
        "\a": "\\a",
        "\b": "\\b",
        "\t": "\\t",
        "\n": "\\n",
        "\v": "\\v",
        "\f": "\\f",
        "\r": "\\r",
        '"': '\\"',
        "\\": "\\\\",
    }
    parts: list[str] = []
    for ch in path:
        if ch in common:
            parts.append(common[ch])
        elif ord(ch) < 32 or ord(ch) == 127:
            parts.append(f"\\{ord(ch):03o}")
        else:
            parts.append(ch)
    return '"' + "".join(parts) + '"'


def _diff_header(block: FileBlock) -> list[str]:
    old = f"a/{block.old_path}"
    new = f"b/{block.new_path}"
    out = [f"diff --git {_quote_diff_path(old)} {_quote_diff_path(new)}"]
    if block.mode == "new":
        out.append("new file mode 100644")
    elif block.mode == "delete":
        out.append("deleted file mode 100644")
    return out


def _diff_keys(doc: TextDocument) -> list[str]:
    keys: list[str] = []
    for line, ending in zip(doc.lines, doc.endings):
        key = line
        if ending == "\r\n":
            key += "\r"
        elif ending == "":
            key += _NOEOL
        keys.append(key)
    return keys


def _context_block_diff(block: FileBlock, target_dir: Path) -> str:
    root = target_dir.resolve(strict=True)
    if block.mode == "new":
        try:
            target = _resolve_target(root, block.new_path)
        except PatchApplyError as exc:
            raise ConversionError(str(exc)) from exc
        if os.path.lexists(str(target)):
            raise ConversionError(
                f"{block.new_path}: file sudah ada; 'new file' tidak menimpa"
            )
        content = _build_new_file(block.ops, block.path)
        old_doc = _empty_document()
        new_doc = _document_from_content(content)
    elif block.mode == "delete":
        target = _resolve_target(root, block.old_path)
        data, _ = _read_regular_file(target, block.old_path, root=root)
        old_doc = decode_text_document(data, block.old_path)
        _apply_ops_document(old_doc, block.ops, block.old_path)
        _validate_delete_coverage(block, len(old_doc.lines))
        new_doc = _empty_document()
    else:
        target = _resolve_target(root, block.new_path)
        data, _ = _read_regular_file(target, block.new_path, root=root)
        old_doc = decode_text_document(data, block.new_path)
        new_lines, new_endings = _apply_block_to_document(block, old_doc, block.new_path)
        new_doc = TextDocument(
            lines=new_lines,
            endings=new_endings,
            newline=old_doc.newline,
            encoding=old_doc.encoding,
            bom=old_doc.bom,
        )

    if block.mode == "modify" and not block.ops:
        return ""

    old_keys = _diff_keys(old_doc)
    new_keys = _diff_keys(new_doc)
    raw = list(
        difflib.unified_diff(
            old_keys,
            new_keys,
            fromfile="__PYPATCH_OLD__",
            tofile="__PYPATCH_NEW__",
            n=3,
            lineterm="",
        )
    )
    if not raw:
        # Tidak ada hunk (mis. file baru/terhapus yang kosong).
        if block.mode in ("new", "delete"):
            return "\n".join(_diff_header(block)) + "\n"
        return ""

    out = _diff_header(block)
    old_header = "/dev/null" if block.mode == "new" else _quote_diff_path(f"a/{block.old_path}")
    new_header = "/dev/null" if block.mode == "delete" else _quote_diff_path(f"b/{block.new_path}")
    out.append(f"--- {old_header}")
    out.append(f"+++ {new_header}")

    for line in raw[2:]:
        if not line:
            out.append(line)
            continue
        prefix = line[0]
        content = line[1:]
        no_newline = content.endswith(_NOEOL)
        if no_newline:
            content = content[:-1]
        out.append(prefix + content)
        if no_newline:
            out.append("\\ No newline at end of file")

    return "\n".join(out) + "\n"


def _zero_context_block_diff(block: FileBlock) -> str:
    if block.mode == "new":
        content = _build_new_file(block.ops, block.path)
        out = _diff_header(block)
        out.append("--- /dev/null")
        out.append(f"+++ {_quote_diff_path(f'b/{block.new_path}')}")
        if content:
            out.append(f"@@ -0,0 +1,{len(content)} @@")
            out.extend(f"+{text}" for text in content)
        return "\n".join(out) + "\n"

    if block.mode == "delete":
        if not block.ops:
            raise ConversionError(
                f"{block.old_path}: 'delete file' tanpa operasi membutuhkan --dir "
                "untuk menghitung jumlah baris"
            )
        deleted_ops = sorted(
            (
                op
                for op in block.ops
                if op.kind in ("del", "del_blank")
            ),
            key=lambda op: op.line_no,
        )
        if [op.line_no for op in deleted_ops] != list(range(1, len(deleted_ops) + 1)):
            raise ConversionError(
                f"{block.old_path}: 'delete file' tanpa --dir membutuhkan operasi '-' "
                "yang berurutan 1..N"
            )
        deleted = [_op_text(op) for op in deleted_ops]
        out = _diff_header(block)
        out.append(f"--- {_quote_diff_path(f'a/{block.old_path}')}")
        out.append("+++ /dev/null")
        out.append(f"@@ -1,{len(deleted)} +0,0 @@")
        out.extend(f"-{text}" for text in deleted)
        return "\n".join(out) + "\n"

    deletions: dict[int, str] = {}
    additions: dict[int, list[str]] = {}
    for op in block.ops:
        if op.kind in ("del", "del_blank"):
            if op.line_no in deletions:
                raise ConversionError(
                    f"{block.path}: baris {op.line_no} dihapus lebih dari sekali"
                )
            deletions[op.line_no] = _op_text(op)
        elif op.kind in ("add", "add_blank"):
            additions.setdefault(op.line_no, []).append(_op_text(op))

    positions = sorted(set(deletions) | set(additions))
    if not positions:
        return ""

    out = _diff_header(block)
    out.append(f"--- {_quote_diff_path(f'a/{block.old_path}')}")
    out.append(f"+++ {_quote_diff_path(f'b/{block.new_path}')}")

    delta = 0
    for pos in positions:
        has_del = pos in deletions
        adds = additions.get(pos, [])
        if has_del and adds:
            old_start, old_count = pos, 1
            new_start, new_count = pos + delta, len(adds)
            body = [f"-{deletions[pos]}"] + [f"+{text}" for text in adds]
        elif has_del:
            old_start, old_count = pos, 1
            new_start, new_count = pos + delta - 1, 0
            body = [f"-{deletions[pos]}"]
        else:
            old_start, old_count = pos, 0
            new_start, new_count = pos + delta + 1, len(adds)
            body = [f"+{text}" for text in adds]
        out.append(
            f"@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        )
        out.extend(body)
        delta += len(adds) - (1 if has_del else 0)

    return "\n".join(out) + "\n"


def to_unified_diff(patch: PyPatch, target_dir: Path | str | None = None) -> str:
    """Konversi ke unified diff.

    Tanpa target_dir: hunk zero-context (gunakan `git apply --unidiff-zero`).
    Dengan target_dir: membaca file asli dan menghasilkan hunk context 3 baris.
    """
    target: Path | None = None
    if target_dir is not None:
        target = Path(target_dir)
        if not target.exists():
            raise ConversionError(f"Direktori target tidak ditemukan: {target}")
        if not target.is_dir():
            raise ConversionError(f"Target bukan direktori: {target}")

    parts: list[str] = []
    for block in patch.blocks:
        if target is not None:
            diff = _context_block_diff(block, target)
        else:
            diff = _zero_context_block_diff(block)
        if diff:
            parts.append(diff)
    return "".join(parts)
# ---------------------------------------------------------------------------
# Membaca file patch
# ---------------------------------------------------------------------------

def decode_patch_bytes(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        body = data[3:]
        encoding = "utf-8"
    elif data.startswith(b"\xff\xfe"):
        body = data[2:]
        encoding = "utf-16-le"
    elif data.startswith(b"\xfe\xff"):
        body = data[2:]
        encoding = "utf-16-be"
    else:
        body = data
        encoding = "utf-8"

    if encoding == "utf-8" and b"\x00" in body:
        raise PatchSyntaxError("File patch mengandung NUL; patch biner tidak didukung.")
    try:
        return body.decode(encoding)
    except UnicodeDecodeError as exc:
        raise PatchSyntaxError(
            f"File patch bukan teks {encoding} yang valid."
        ) from exc


def read_patch_file(path: Path | str) -> PyPatch:
    patch_path = Path(path)
    try:
        if not patch_path.exists():
            raise PatchFileError(f"File patch tidak ditemukan: {patch_path}")
        if not patch_path.is_file():
            raise PatchFileError(f"Bukan file patch: {patch_path}")
        data = patch_path.read_bytes()
    except PatchFileError:
        raise
    except OSError as exc:
        raise PatchFileError(f"Tidak bisa membaca patch {patch_path}: {exc}") from exc
    return parse(decode_patch_bytes(data))


def _generator_path(path: Path, base: Path) -> str:
    """Return a safe v1 path relative to the generated patch's target root."""
    absolute = path.resolve()
    try:
        relative = absolute.relative_to(base.resolve())
    except ValueError:
        raise PatchSyntaxError(
            "Target generator harus berada di dalam direktori kerja "
            "agar path .pypatch tetap relatif dan aman"
        )
    return relative.as_posix()


def _write_generated_patch(path: Path, data: bytes, *, force: bool) -> None:
    parent = path.parent
    temporary: str | None = None
    try:
        parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if force:
            os.replace(temporary, path)
            temporary = None
        else:
            # Hard-link publication is atomic and fails with EEXIST if a
            # concurrent process created the destination after any advisory
            # pre-check. It never replaces an existing destination.
            try:
                os.link(temporary, path)
            except FileExistsError as exc:
                raise PatchFileError(
                    f"Output sudah ada: {path}; gunakan --force untuk menimpanya"
                ) from exc
            os.unlink(temporary)
            temporary = None
    except OSError as exc:
        if isinstance(exc, PatchFileError):
            raise
        raise PatchFileError(f"Tidak bisa menulis output {path}: {exc}") from exc
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def generate_custom_patch(
    target_file: Path | str,
    start_line: int,
    end_line: int,
    output: Path | str,
    *,
    context: int = 0,
    force: bool = False,
    stdout: bool = False,
    version: int = 1,
) -> str:
    """Generate template v1/v2 tanpa mengubah target.

    Baris target dibuat sebagai pasangan delete/add (v1) atau ``[replace N]``
    (v2) identik sehingga template langsung lolos ``check`` dan dapat diedit
    menjadi replacement. Spasi, TAB, dan baris kosong dipertahankan apa adanya
    lewat payload escape yang menentukan. Komentar ``KEEP CONTEXT``/``REPLACE``
    menjelaskan maksud setiap bagian; komentar tidak menjadi operasi patch.
    """
    if start_line < 1 or end_line < start_line:
        raise PatchSyntaxError("Rentang baris harus 1 <= start <= end")
    if context < 0:
        raise PatchSyntaxError("--context tidak boleh negatif")
    if version not in (1, 2):
        raise PatchSyntaxError("Versi format generator harus 1 atau 2")

    source = Path(target_file)
    if not stdout:
        source_canonical = source.resolve(strict=False)
        output_canonical = Path(output).resolve(strict=False)
        if source_canonical == output_canonical:
            raise PatchSyntaxError(
                "Source dan output tidak boleh menunjuk file yang sama."
            )
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise PatchFileError(f"Tidak bisa membaca target {source}: {exc}") from exc
    doc = decode_text_document(data, str(source))
    total = len(doc.lines)
    if end_line > total:
        raise PatchSyntaxError(
            f"Rentang baris {start_line}-{end_line} di luar file "
            f"({total} baris)"
        )

    first = max(1, start_line - context)
    last = min(total, end_line + context)
    rel = _generator_path(source, Path.cwd())
    header = VERSION_HEADER_V2 if version == 2 else VERSION_HEADER
    lines = [header, f"--- {rel}", f"+++ {rel}"]
    if context:
        lines.append(f"# Context: lines {first}-{last}; target remains {start_line}-{end_line}")
    for number in range(first, last + 1):
        content = doc.lines[number - 1]
        if number < start_line or number > end_line:
            lines.append(f"# KEEP CONTEXT {number}: {content}")
            continue
        if version == 2:
            lines.append(
                f"# REPLACE {number}: edit the + line; - preserves exact source"
            )
            lines.append(f"[replace {number}]")
            if content == "":
                lines.append("-")
                lines.append("+")
            else:
                encoded = _encode_operation_payload(content)
                lines.append(f"-{encoded}")
                lines.append(f"+{encoded}")
            continue
        lines.append(f"# REPLACE {number}: edit the + line; - preserves exact source")
        if content == "":
            lines.append(f"{number}--")
            lines.append(f"{number}+")
        else:
            encoded = _encode_operation_payload(content)
            lines.append(f"{number}-{encoded}")
            lines.append(f"{number}+{encoded}")

    generated = "\n".join(lines) + "\n"
    if stdout:
        _emit_text(generated)
    else:
        output_path = Path(output)
        _write_generated_patch(output_path, generated.encode("utf-8"), force=force)
        print(
            f"Generated {output_path}: {source} lines {start_line}-{end_line} "
            f"({end_line - start_line + 1} target lines)"
        )
    return generated


def cmd_custom_patch(args: argparse.Namespace) -> int:
    target, start, end, output = args.custpatch
    try:
        start_line = int(start)
        end_line = int(end)
    except ValueError as exc:
        raise PatchSyntaxError("start_line dan end_line harus berupa angka") from exc
    generate_custom_patch(
        target,
        start_line,
        end_line,
        output,
        context=args.context,
        force=args.force,
        stdout=args.stdout,
        version=getattr(args, "format_version", 1),
    )
    return 0


# ---------------------------------------------------------------------------
# Reverse & info
# ---------------------------------------------------------------------------

def _v2_payload_line(sign: str, text: str) -> str:
    if text == "":
        return sign
    return sign + _encode_operation_payload(text)


def _v2_ops_to_ops(v2_ops: list[V2Op]) -> list[Op]:
    ops: list[Op] = []
    for op in v2_ops:
        if op.kind == "replace":
            for offset, text in enumerate(op.old):
                ops.append(_new_op(op.line_no + offset, text, add=False))
            for text in op.new:
                ops.append(_new_op(op.line_no - 1, text, add=True))
        elif op.kind == "insert_after":
            for text in op.new:
                ops.append(_new_op(op.line_no, text, add=True))
        elif op.kind == "insert_before":
            for text in op.new:
                ops.append(_new_op(op.line_no - 1, text, add=True))
        elif op.kind == "delete":
            for offset, text in enumerate(op.old):
                ops.append(_new_op(op.line_no + offset, text, add=False))
        else:
            raise ConversionError(f"Jenis operasi v2 tidak dikenal: {op.kind!r}")
    return ops


def _delete_file_content(block: FileBlock) -> list[str]:
    if not block.ops:
        raise ConversionError(
            f"{block.path}: 'delete file' tidak memiliki isi asli; "
            "tidak dapat dibalik menjadi 'new file' tanpa data"
        )
    ordered = sorted(block.ops, key=lambda item: item.line_no)
    if [op.line_no for op in ordered] != list(range(1, len(ordered) + 1)):
        raise ConversionError(
            f"{block.path}: isi 'delete file' tidak berurutan 1..N; "
            "tidak dapat dibalik dengan aman"
        )
    content: list[str] = []
    for op in ordered:
        if op.kind not in ("del", "del_blank"):
            raise ConversionError(
                f"{block.path}: 'delete file' hanya boleh berisi baris '-'"
            )
        content.append(_op_text(op))
    return content


def _reverse_v1_modify(block: FileBlock) -> FileBlock:
    adds: dict[int, list[str]] = {}
    dels: dict[int, str] = {}
    for op in block.ops:
        if op.kind in ("del", "del_blank"):
            if op.line_no in dels:
                raise ConversionError(
                    f"{block.path}: baris {op.line_no} dihapus lebih dari sekali; "
                    "tidak dapat dibalik"
                )
            dels[op.line_no] = _op_text(op)
        elif op.kind in ("add", "add_blank"):
            adds.setdefault(op.line_no, []).append(_op_text(op))
        else:
            raise ConversionError(
                f"{block.path}: jenis operasi tidak dikenal: {op.kind!r}"
            )

    max_pos = max([0, *adds.keys(), *dels.keys()])
    reversed_ops: list[Op] = []
    delta = 0
    for line_no in range(max_pos + 1):
        position_adds = adds.get(line_no, [])
        deleted = line_no in dels and line_no >= 1
        if deleted:
            p = line_no + delta
            if position_adds:
                for offset, text in enumerate(position_adds):
                    reversed_ops.append(_new_op(p + offset, text, add=False))
                reversed_ops.append(_new_op(p - 1, dels[line_no], add=True))
            else:
                reversed_ops.append(_new_op(p - 1, dels[line_no], add=True))
        elif position_adds:
            start = line_no + delta + 1
            for offset, text in enumerate(position_adds):
                reversed_ops.append(_new_op(start + offset, text, add=False))
        delta += len(position_adds) - (1 if deleted else 0)

    reversed_block = FileBlock(
        old_path=block.old_path, new_path=block.new_path, mode="modify"
    )
    reversed_block.ops = reversed_ops
    return reversed_block


def _reverse_v1_block(block: FileBlock) -> FileBlock:
    if block.mode == "new":
        return FileBlock(
            old_path=block.old_path, new_path=block.new_path, mode="delete"
        )
    if block.mode == "delete":
        content = _delete_file_content(block)
        reversed_block = FileBlock(
            old_path=block.old_path, new_path=block.new_path, mode="new"
        )
        for offset, text in enumerate(content):
            reversed_block.ops.append(_new_op(offset + 1, text, add=True))
        return reversed_block
    if block.mode != "modify":
        raise ConversionError(f"{block.path}: mode blok tidak dikenal: {block.mode!r}")
    return _reverse_v1_modify(block)


def _reverse_v2_modify(block: FileBlock) -> FileBlock:
    # Bentuk paling umum: satu [replace N] dengan baris pengganti. Tukar
    # old/new secara langsung agar hasil reverse tetap berupa [replace N].
    if len(block.v2_ops) == 1:
        op = block.v2_ops[0]
        if op.kind == "replace" and op.new:
            reversed_block = FileBlock(
                old_path=block.old_path, new_path=block.new_path, mode="modify"
            )
            reversed_block.v2_ops = [
                V2Op("replace", op.line_no, tuple(op.new), tuple(op.old))
            ]
            reversed_block.ops = _v2_ops_to_ops(reversed_block.v2_ops)
            return reversed_block

    # Balik operasi statis aktual (bukan mengurutkan ulang direktif sumber):
    # dua direktif berbeda dapat menyisipkan baris pada anchor yang sama,
    # sehingga urutan kemunculan direktif menentukan urutan baris hasil.
    static_reversed = _reverse_v1_modify(block)
    deletions: list[V2Op] = []
    addition_groups: dict[int, list[str]] = {}
    for op in static_reversed.ops:
        text = _op_text(op)
        if op.kind in ("del", "del_blank"):
            deletions.append(V2Op("delete", op.line_no, (text,), ()))
        elif op.kind in ("add", "add_blank"):
            addition_groups.setdefault(op.line_no, []).append(text)
        else:
            raise ConversionError(
                f"{block.path}: jenis operasi hasil reverse tidak dikenal: {op.kind!r}"
            )

    reversed_ops: list[V2Op] = sorted(deletions, key=lambda op: op.line_no)
    for anchor in sorted(addition_groups):
        reversed_ops.append(
            V2Op("insert_after", anchor, (), tuple(addition_groups[anchor]))
        )

    reversed_block = FileBlock(
        old_path=block.old_path, new_path=block.new_path, mode="modify"
    )
    reversed_block.v2_ops = reversed_ops
    reversed_block.ops = _v2_ops_to_ops(reversed_ops)
    return reversed_block


def _reverse_v2_block(block: FileBlock) -> FileBlock:
    if block.mode == "new":
        return FileBlock(
            old_path=block.old_path, new_path=block.new_path, mode="delete"
        )
    if block.mode == "delete":
        content = _delete_file_content(block)
        reversed_block = FileBlock(
            old_path=block.old_path, new_path=block.new_path, mode="new"
        )
        for offset, text in enumerate(content):
            reversed_block.ops.append(_new_op(offset + 1, text, add=True))
        return reversed_block
    if block.mode != "modify":
        raise ConversionError(f"{block.path}: mode blok tidak dikenal: {block.mode!r}")
    return _reverse_v2_modify(block)


def reverse_patch(patch: PyPatch) -> PyPatch:
    """Balik patch v1/v2 tanpa filesystem; hasil harus lolos check."""
    result = PyPatch(raw="", version=patch.version)
    for block in patch.blocks:
        if patch.version == 2:
            result.blocks.append(_reverse_v2_block(block))
        else:
            result.blocks.append(_reverse_v1_block(block))
    result.raw = render_patch(result)
    return result


def _render_v1_block(block: FileBlock) -> list[str]:
    lines = [f"--- {block.old_path}", f"+++ {block.new_path}"]
    if block.mode == "new":
        lines.append("new file")
    elif block.mode == "delete":
        lines.append("delete file")
    for op in block.ops:
        if op.kind == "del_blank":
            lines.append(f"{op.line_no}--")
        elif op.kind == "del":
            lines.append(f"{op.line_no}-{_v2_payload_line('', op.text)}")
        elif op.kind == "add_blank":
            lines.append(f"{op.line_no}+")
        elif op.kind == "add":
            lines.append(f"{op.line_no}+{_v2_payload_line('', op.text)}")
        else:
            raise ConversionError(f"{block.path}: jenis operasi tidak dikenal: {op.kind!r}")
    return lines


def _render_v2_block(block: FileBlock) -> list[str]:
    lines = [f"--- {block.old_path}", f"+++ {block.new_path}"]
    if block.mode == "new":
        lines.append("new file")
        for op in block.ops:
            if op.kind not in ("add", "add_blank"):
                raise ConversionError(f"{block.path}: file baru hanya boleh berisi '+'")
            lines.append(_v2_payload_line("+", _op_text(op)))
        return lines
    if block.mode == "delete":
        lines.append("delete file")
        for op in block.ops:
            if op.kind not in ("del", "del_blank"):
                raise ConversionError(f"{block.path}: file terhapus hanya boleh berisi '-'")
            lines.append(_v2_payload_line("-", _op_text(op)))
        return lines
    for op in block.v2_ops:
        if op.kind == "replace":
            lines.append(f"[replace {op.line_no}]")
            for text in op.old:
                lines.append(_v2_payload_line("-", text))
            for text in op.new:
                lines.append(_v2_payload_line("+", text))
        elif op.kind == "insert_after":
            lines.append(f"[insert-after {op.line_no}]")
            for text in op.new:
                lines.append(_v2_payload_line("+", text))
        elif op.kind == "insert_before":
            lines.append(f"[insert-before {op.line_no}]")
            for text in op.new:
                lines.append(_v2_payload_line("+", text))
        elif op.kind == "delete":
            lines.append(f"[delete {op.line_no}]")
            for text in op.old:
                lines.append(_v2_payload_line("-", text))
        else:
            raise ConversionError(f"{block.path}: jenis operasi v2 tidak dikenal: {op.kind!r}")
    return lines


def render_patch(patch: PyPatch) -> str:
    header = VERSION_HEADER_V2 if patch.version == 2 else VERSION_HEADER_V1
    lines = [header]
    for block in patch.blocks:
        if patch.version == 2:
            lines.extend(_render_v2_block(block))
        else:
            lines.extend(_render_v1_block(block))
    return "\n".join(lines) + "\n"


def collect_patch_info(patch: PyPatch) -> dict[str, object]:
    insertions = sum(block.adds for block in patch.blocks)
    deletions = sum(block.dels for block in patch.blocks)
    replacements = 0
    for block in patch.blocks:
        if patch.version == 2:
            replacements += sum(1 for op in block.v2_ops if op.kind == "replace")
        else:
            add_lines = {op.line_no for op in block.ops if op.kind in ("add", "add_blank")}
            del_lines = {op.line_no for op in block.ops if op.kind in ("del", "del_blank")}
            replacements += len(add_lines & del_lines)

    texts: list[str] = []
    for block in patch.blocks:
        for op in block.ops:
            texts.append(_op_text(op))
    raw = patch.raw
    raw_tab = 0
    escaped_e = 0
    escaped_t = 0
    for line in raw.split("\n"):
        line = line.removesuffix("\r")
        if patch.version == 2:
            m = re.match(r"^[ \t]*[-+](.*)$", line)
        else:
            m = re.match(r"^[ \t]*\d+[-+](.*)$", line)
        if m is None:
            continue
        rest = m.group(1)
        if rest == "":
            continue
        # Payload dapat ditulis langsung setelah penanda atau didahului satu
        # spasi pemisah. Deteksi harus melihat payload setelah pemisah agar
        # bentuk ``+ \\T2x`` dan ``+ \\e\\tfoo`` ikut terhitung.
        payload_syntax = rest.removeprefix(" ")
        if payload_syntax.startswith("\\e"):
            escaped_e += 1
        elif payload_syntax.startswith("\\T"):
            escaped_t += 1
        elif "\t" in payload_syntax:
            raw_tab += 1

    return {
        "tool_version": __version__,
        "format": "pypatch",
        "format_version": patch.version,
        "syntax": "ok",
        "files": len(patch.blocks),
        "targets": [block.path for block in patch.blocks],
        "operations": {
            "total": insertions + deletions,
            "insertions": insertions,
            "deletions": deletions,
            "replacements": replacements,
        },
        "files_create": sum(1 for block in patch.blocks if block.mode == "new"),
        "files_delete": sum(1 for block in patch.blocks if block.mode == "delete"),
        "files_modify": sum(1 for block in patch.blocks if block.mode == "modify"),
        "tab_usage": {
            "raw_tab": raw_tab,
            "escape_e": escaped_e,
            "escape_T": escaped_t,
            "total": raw_tab + escaped_e + escaped_t,
        },
        "whitespace": {
            "leading_tabs": sum(1 for text in texts if text.startswith("\t")),
            "tabs_anywhere": sum(1 for text in texts if "\t" in text),
            "trailing_spaces": sum(
                1 for text in texts if text != "" and text.endswith(" ")
            ),
            "trailing_tabs": sum(
                1 for text in texts if text != "" and text.endswith("\t")
            ),
            "empty_lines": sum(1 for text in texts if text == ""),
            "crlf": "\r\n" in raw,
            "final_newline": raw.endswith("\n"),
        },
    }


def cmd_info(args: argparse.Namespace) -> int:
    patch = read_patch_file(args.patch)
    info = collect_patch_info(patch)
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    operations = info["operations"]
    tabs = info["tab_usage"]
    whitespace = info["whitespace"]
    print(c("📄 Info patch", C.BOLD))
    print(f"  Format       : .pypatch v{info['format_version']}")
    print(f"  Status       : {info['syntax']}")
    print(f"  File         : {info['files']}")
    print(f"  Target       : {', '.join(info['targets']) or '(tidak ada)'}")
    print(
        "  Operasi      : total {total}, sisip {insertions}, hapus {deletions}, "
        "replace {replacements}".format(**operations)
    )
    print(
        f"  File baru    : {info['files_create']} | "
        f"File hapus   : {info['files_delete']} | "
        f"Modify       : {info['files_modify']}"
    )
    print(
        f"  TAB          : raw {tabs['raw_tab']}, \\e {tabs['escape_e']}, "
        f"\\T {tabs['escape_T']}"
    )
    print(
        f"  Whitespace   : leading_tab {whitespace['leading_tabs']}, "
        f"trailing_space {whitespace['trailing_spaces']}, "
        f"CRLF {whitespace['crlf']}, final_newline {whitespace['final_newline']}"
    )
    return 0


def cmd_reverse(args: argparse.Namespace) -> int:
    patch = read_patch_file(args.input)
    reversed_patch = reverse_patch(patch)
    generated = render_patch(reversed_patch)
    if args.stdout:
        _emit_text(generated)
    else:
        if not args.output:
            raise PatchSyntaxError("Output reverse wajib diisi (atau gunakan --stdout)")
        output_path = Path(args.output)
        _write_generated_patch(output_path, generated.encode("utf-8"), force=args.force)
        print(
            f"Reversed {args.input} -> {output_path} "
            f"({len(reversed_patch.blocks)} blok, v{reversed_patch.version})"
        )
    return 0


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------

def cmd_preview(args: argparse.Namespace) -> int:
    patch = read_patch_file(args.patch)
    print(c("📊 Ringkasan patch", C.BOLD))
    print(f"  File       : {len(patch.blocks)}")
    print(f"  Ditambah   : {c('+' + str(sum(b.adds for b in patch.blocks)), C.GREEN)}")
    print(f"  Dihapus    : {c('-' + str(sum(b.dels for b in patch.blocks)), C.RED)}")
    print()
    for block in patch.blocks:
        print(render_block(block))
    return 0


def _print_plan_errors(errors: list[tuple[str, str]], stop_on_error: bool = False) -> None:
    for rel, message in (errors[:1] if stop_on_error else errors):
        print(f"  ❌ {rel}: {message}", file=sys.stderr)


def cmd_check(args: argparse.Namespace) -> int:
    patch = read_patch_file(args.patch)
    plan = build_plan(patch, args.dir)
    for change in plan.changes:
        print(f"  ✅ {change.summary}")
    if plan.errors:
        _print_plan_errors(plan.errors)
        print(c("\n❌ Ada blok yang gagal.", C.RED, sys.stderr), file=sys.stderr)
        return 1
    print(c("\n✅ Semua blok bisa diterapkan.", C.GREEN))
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    patch = read_patch_file(args.patch)

    if args.interactive:
        patch = interactive_select(patch)
        if not patch.blocks:
            print("Tidak ada yang dipilih. Batal.")
            return 0

    plan = build_plan(patch, args.dir)
    if plan.errors:
        _print_plan_errors(plan.errors, stop_on_error=args.stop_on_error)
        print(c("\n❌ Ada yang gagal; tidak ada file yang diubah.", C.RED, sys.stderr), file=sys.stderr)
        return 1

    if not plan.changes:
        print("Tidak ada perubahan.")
        return 0

    if args.dry_run:
        for change in plan.changes:
            print(f"  ✅ {change.summary}")
        print(c("\n✅ Dry-run selesai (tidak ada file diubah).", C.GREEN))
        return 0

    backup_dir: Path | None = None
    if not args.no_backup:
        storage = getattr(args, "backup_dir", None)
        backup_dir = create_project_backup(
            plan,
            patch_file=args.patch,
            patch_version=patch.version,
            backup_root=storage,
        )

    try:
        commit_plan(plan, backup_dir)
    except PyPatchError:
        if backup_dir is not None and backup_dir.exists():
            print(
                c(
                    f"Rollback: pypatch undo {backup_dir}",
                    C.YELLOW,
                    sys.stderr,
                ),
                file=sys.stderr,
            )
        raise

    for change in plan.changes:
        print(f"  \u2705 {change.summary}")
    print(c("\n\u2705 Selesai.", C.GREEN))
    if backup_dir is not None:
        print(c(f"Backup: {backup_dir}", C.DIM))
        print(c(f"   ID: {backup_dir.name}", C.DIM))
        print(c(f"Undo: pypatch undo {backup_dir}", C.DIM))
    return 0

def cmd_undo(args: argparse.Namespace) -> int:
    trusted = Path(args.target) if args.target else Path.cwd()
    storage = getattr(args, "backup_dir", None)
    backup_path = resolve_backup_ref(
        getattr(args, "backup_ref", None), storage
    )
    return undo_backup(
        backup_path,
        cleanup=args.cleanup,
        force=args.force,
        dry_run=bool(getattr(args, "dry_run", False)),
        trusted_target=trusted,
    )


def _backup_root_from_args(args: argparse.Namespace) -> Path:
    configured = getattr(args, "backup_dir", None)
    return Path(configured) if configured else _default_backup_root()


def cmd_backup_list(args: argparse.Namespace) -> int:
    root = _backup_root_from_args(args)
    records = list_backups(root)
    if not records:
        print(f"Belum ada backup di {root}.")
        return 0
    print(
        f"{'ID':<12} {'Status':<10} {'File':>4}  {'Dibuat':<26} Target"
    )
    for record in records:
        if record["valid"]:
            created = str(record["created"] or "-")
            print(
                f"{record['id']!s:<12} {'OK':<10} {int(record['files']):>4}  "
                f"{created:<26} {record['target']}"
            )
        else:
            print(
                f"{record['id']!s:<12} {'RUSAK':<10} {'-':>4}  "
                f"{'-':<26} {record['error']}"
            )
    print(f"Total backup: {len(records)}")
    return 0


def cmd_backup_info(args: argparse.Namespace) -> int:
    root = _backup_root_from_args(args)
    path = _resolve_managed_backup(args.ref, root)
    manifest = load_backup(path)
    if args.json:
        payload = {
            "id": manifest.backup_id or manifest.root.name,
            "path": str(manifest.root),
            "created": manifest.created,
            "tool_version": manifest.tool_version,
            "target": str(manifest.target),
            "patch_file": manifest.patch_file,
            "patch_version": manifest.patch_version,
            "layout": manifest.layout,
            "dirs": list(manifest.dirs),
            "files": [
                {
                    "path": entry.rel_path,
                    "existed": entry.existed,
                    "size": len(entry.data) if entry.data is not None else None,
                    "mode": entry.mode,
                    "after_exists": entry.after_exists,
                    "after_sha256": entry.after_sha256,
                    "after_size": entry.after_size,
                }
                for entry in manifest.entries
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0
    print(format_backup_info(manifest))
    return 0


def cmd_backup_verify(args: argparse.Namespace) -> int:
    root = _backup_root_from_args(args)
    path = _resolve_managed_backup(args.ref, root)
    manifest = verify_backup(path)
    for entry in manifest.entries:
        detail = "baru dibuat" if not entry.existed else (
            f"{len(entry.data) if entry.data is not None else 0} byte"
        )
        print(f"  ✅ {entry.rel_path} ({detail})")
    print(
        c(
            f"✅ Backup {manifest.backup_id or manifest.root.name} valid: "
            f"{len(manifest.entries)} file, checksum & ukuran cocok.",
            C.GREEN,
        )
    )
    return 0


def cmd_backup_remove(args: argparse.Namespace) -> int:
    root = _backup_root_from_args(args)
    if args.all and args.ref:
        raise BackupError("Gunakan salah satu: ID backup atau --all, bukan keduanya")
    if args.all:
        dirs = _backup_dirs(root)
        if not dirs:
            print(f"Tidak ada backup di {root}.")
            return 0
        print(f"Menghapus {len(dirs)} backup.")
        remove_backups(root, [item.name for item in dirs], yes=args.yes)
        return 0
    if not args.ref:
        raise BackupError("Sebutkan ID backup, 'latest', atau gunakan --all")
    path = _resolve_managed_backup(args.ref, root)
    remove_backups(root, [str(path)], yes=args.yes)
    return 0


def cmd_backup_export(args: argparse.Namespace) -> int:
    root = _backup_root_from_args(args)
    path = _resolve_managed_backup(args.ref, root)
    output = export_backup(path, args.output, force=args.force)
    print(f"✅ Backup diekspor ke {output}")
    return 0


def cmd_backup_import(args: argparse.Namespace) -> int:
    root = _backup_root_from_args(args)
    imported = import_backup(args.archive, backup_root=root)
    print(f"✅ Backup diimpor sebagai {imported.name}: {imported}")
    return 0


def _backup_menu_list(root: Path) -> None:
    records = list_backups(root)
    if not records:
        print(f"Belum ada backup di {root}.")
        return
    for record in records:
        if record["valid"]:
            print(
                f"  {record['id']}: {record['files']} file, target {record['target']}, "
                f"dibuat {record['created'] or '-'}"
            )
        else:
            print(f"  {record['id']}: RUSAK ({record['error']})")


def _ask(prompt: str, default: str = "") -> str:
    try:
        value = input(prompt)
    except EOFError:
        return default
    return value.strip()


def cmd_backup_menu(args: argparse.Namespace) -> int:
    """Menu backup interaktif. Tidak bergantung pada paket eksternal."""
    if not sys.stdin.isatty():
        print(
            "Menu interaktif membutuhkan TTY. Gunakan subperintah:\n"
            "  pypatch backup list\n"
            "  pypatch backup info <id>\n"
            "  pypatch backup verify <id>\n"
            "  pypatch backup export <id> <output.zip>\n"
            "  pypatch backup import <arsip.zip>\n"
            "  pypatch backup remove <id|latest|--all> [--yes]\n"
            "  pypatch undo <id|latest> [--dry-run]"
        )
        return 0
    root = _backup_root_from_args(args)
    while True:
        print()
        print(c("=== pypatch backup manager ===", C.BOLD))
        print("  1. list backup")
        print("  2. inspect (info) backup")
        print("  3. verify backup")
        print("  4. undo backup")
        print("  5. export backup ke ZIP")
        print("  6. import backup dari ZIP")
        print("  7. remove satu backup")
        print("  8. remove semua backup")
        print("  0. keluar")
        choice = _ask("Pilih menu: ")
        if choice in ("0", "q", "quit", "exit", ""):
            print("Keluar dari backup manager.")
            return 0
        if choice == "1":
            _backup_menu_list(root)
        elif choice in ("2", "3", "4", "5"):
            ref = _ask("ID backup (kosong = latest): ")
            try:
                path = _resolve_managed_backup(ref or "latest", root)
                manifest = load_backup(path)
                if choice == "2":
                    print(format_backup_info(manifest))
                elif choice == "3":
                    verified = verify_backup(path)
                    print(
                        f"✅ Backup {verified.backup_id or verified.root.name} valid: "
                        f"{len(verified.entries)} file."
                    )
                elif choice == "4":
                    trusted = manifest.target
                    undo_backup(
                        path,
                        cleanup=False,
                        force=False,
                        trusted_target=trusted,
                    )
                else:
                    output = _ask("Path output ZIP: ")
                    if output:
                        print(f"✅ Diekspor ke {export_backup(path, output)}")
            except PyPatchError as exc:
                print(c(f"❌ {exc}", C.RED, sys.stderr))
        elif choice == "6":
            archive = _ask("Path arsip ZIP: ")
            if archive:
                try:
                    imported = import_backup(archive, backup_root=root)
                    print(f"✅ Diimpor sebagai {imported.name}")
                except PyPatchError as exc:
                    print(c(f"❌ {exc}", C.RED, sys.stderr))
        elif choice == "7":
            ref = _ask("ID backup yang dihapus: ")
            if ref:
                try:
                    remove_backups(root, [ref], yes=False)
                except PyPatchError as exc:
                    print(c(f"❌ {exc}", C.RED, sys.stderr))
        elif choice == "8":
            try:
                remove_backups(root, [item.name for item in _backup_dirs(root)], yes=False)
            except PyPatchError as exc:
                print(c(f"❌ {exc}", C.RED, sys.stderr))
        else:
            print("Pilihan tidak dikenal. Masukkan angka 0-8.")


def cmd_convert(args: argparse.Namespace) -> int:
    patch = read_patch_file(args.patch)
    diff = to_unified_diff(patch, args.dir)
    _emit_text(diff)
    return 0


def cmd_json(args: argparse.Namespace) -> int:
    patch = read_patch_file(args.patch)
    data = {
        "version": __version__,
        "format": "pypatch",
        "format_version": patch.version,
        "files": [
            {
                "old_path": block.old_path,
                "new_path": block.new_path,
                "mode": block.mode,
                "adds": block.adds,
                "dels": block.dels,
                "ops": [
                    {"line": op.line_no, "kind": op.kind, "text": op.text}
                    for op in block.ops
                ],
            }
            for block in patch.blocks
        ],
    }
    print(json.dumps(data, indent=2))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

EPILOG = """
Contoh:
  pypatch preview fix.pypatch
  pypatch check fix.pypatch -d /path/ke/repo
  pypatch apply fix.pypatch -d . --dry-run
  pypatch apply fix.pypatch -d . -i
  pypatch undo                         # undo backup terbaru di .pypatch-backup
  pypatch undo latest
  pypatch undo backup_001 --dry-run
  pypatch undo .pypatch-backup/backup_001 --target /path/ke/repo
  pypatch backup list
  pypatch backup info backup_001
  pypatch backup verify backup_001
  pypatch backup export backup_001 arsip.zip
  pypatch backup import arsip.zip
  pypatch backup remove backup_001 --yes
  pypatch backup remove --all --yes
  pypatch backup                       # menu interaktif (TTY)
  pypatch reverse fix.pypatch balik.pypatch
  pypatch info fix.pypatch --json
  pypatch convert fix.pypatch --to unified
  pypatch convert fix.pypatch -d . --to unified
  pypatch json fix.pypatch
  pypatch --custpatch drivers/example.c 100 120 example.pypatch
  pypatch --custpatch drivers/example.c 100 120 example.pypatch --version 2
  pypatch -cp drivers/example.c 100 120 example.pypatch --context 3

Format .pypatch v1:
  # pypatch v1
  --- hello.txt
  +++ hello.txt
  2- Ini baris kedua
  2+ Ini baris kedua yang diperbaiki
  0+ Baris baru di awal file

Format .pypatch v2:
  # pypatch v2
  --- hello.txt
  +++ hello.txt
  [replace 2]
  - Ini baris kedua
  + Ini baris kedua yang diperbaiki
  [insert-after 2]
  + Baris sisipan
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="pypatch",
        description="Tool patch modern untuk format .pypatch v1 dan v2.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--version",
        nargs="?",
        const="tool",
        default=None,
        metavar="1|2",
        help="Tanpa argumen: tampilkan versi pypatch. Dengan --custpatch: "
        "pilih versi format (1 atau 2, default 1).",
    )
    ap.add_argument(
        "--patch-version", dest="format_version", type=int, choices=(1, 2),
        default=None, help="Versi format keluaran --custpatch (alias --version 1|2)",
    )
    ap.add_argument(
        "--custpatch", "-cp", nargs=4, metavar=("TARGET", "START", "END", "OUTPUT"),
        help="Generate template .pypatch untuk rentang baris target",
    )
    ap.add_argument(
        "--context", type=int, default=0,
        help="Konteks tambahan untuk --custpatch (default: 0)",
    )
    ap.add_argument(
        "--force", action="store_true",
        help="Timpa output generator yang sudah ada",
    )
    ap.add_argument(
        "--stdout", action="store_true",
        help="Kirim hasil --custpatch ke stdout, bukan file output",
    )
    sub = ap.add_subparsers(dest="cmd", metavar="<perintah>")

    p = sub.add_parser("preview", help="Tampilkan ringkasan patch + operasi")
    p.add_argument("patch", help="File .pypatch")
    p.set_defaults(func=cmd_preview)

    p = sub.add_parser("check", help="Validasi format + cek bisa diterapkan")
    p.add_argument("patch", help="File .pypatch")
    p.add_argument("-d", "--dir", default=".", help="Direktori target (default: .)")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("apply", help="Terapkan patch ke direktori target")
    p.add_argument("patch", help="File .pypatch")
    p.add_argument("-d", "--dir", default=".", help="Direktori target (default: .)")
    p.add_argument("--dry-run", action="store_true", help="Tampilkan yang akan dilakukan, tanpa mengubah file")
    p.add_argument("-i", "--interactive", action="store_true", help="Pilih blok secara interaktif")
    p.add_argument("--no-backup", action="store_true", help="Jangan buat backup")
    p.add_argument("--stop-on-error", action="store_true", help="Tampilkan hanya error pertama")
    p.add_argument(
        "--backup-dir", default=None,
        help="Direktori penyimpanan backup (default: .pypatch-backup di direktori kerja)",
    )
    p.set_defaults(func=cmd_apply)

    p = sub.add_parser("undo", help="Rollback dari backup (path/ID/latest)")
    p.add_argument(
        "backup_ref", nargs="?", default=None,
        help="Path backup, ID (mis. backup_001 atau 1), atau 'latest' (default: latest)",
    )
    p.add_argument("--dry-run", action="store_true", help="Tampilkan rencana undo tanpa mengubah file")
    p.add_argument("--cleanup", action="store_true", help="Hapus direktori backup setelah undo berhasil")
    p.add_argument(
        "--backup-dir", default=None,
        help="Direktori penyimpanan backup (default: .pypatch-backup)",
    )
    p.add_argument(
        "--target",
        help="Target yang diwajibkan; harus sama dengan target pada manifest "
        "(default: direktori kerja). Gunakan ini bila undo dijalankan dari "
        "luar direktori target.",
    )
    p.add_argument(
        "--force",
        action="store_true",
        help="Timpa file yang isinya berubah setelah patch diterapkan",
    )
    p.set_defaults(func=cmd_undo)

    p = sub.add_parser("backup", help="Kelola backup (list/info/verify/remove/export/import)")
    p.add_argument(
        "--backup-dir", default=None,
        help="Direktori penyimpanan backup (default: .pypatch-backup)",
    )
    p.set_defaults(func=cmd_backup_menu, backup_cmd=None)
    bsub = p.add_subparsers(dest="backup_cmd", metavar="<aksi>")

    bp = bsub.add_parser("list", help="Daftar backup")
    bp.add_argument("--backup-dir", default=argparse.SUPPRESS)
    bp.set_defaults(func=cmd_backup_list)

    bp = bsub.add_parser("info", help="Tampilkan detail backup")
    bp.add_argument("ref", help="ID backup")
    bp.add_argument("--json", action="store_true", help="Output JSON")
    bp.add_argument("--backup-dir", default=argparse.SUPPRESS)
    bp.set_defaults(func=cmd_backup_info)

    bp = bsub.add_parser("verify", help="Verifikasi manifest, file, SHA-256, ukuran")
    bp.add_argument("ref", help="ID backup")
    bp.add_argument("--backup-dir", default=argparse.SUPPRESS)
    bp.set_defaults(func=cmd_backup_verify)

    bp = bsub.add_parser("remove", help="Hapus backup terpilih")
    bp.add_argument("ref", nargs="?", default=None, help="ID backup atau 'latest'")
    bp.add_argument("--all", action="store_true", help="Hapus semua backup")
    bp.add_argument("--yes", action="store_true", help="Lewati konfirmasi interaktif")
    bp.add_argument("--backup-dir", default=argparse.SUPPRESS)
    bp.set_defaults(func=cmd_backup_remove)

    bp = bsub.add_parser("export", help="Ekspor backup ke ZIP portabel")
    bp.add_argument("ref", help="ID backup")
    bp.add_argument("output", help="File output .zip")
    bp.add_argument("--force", action="store_true", help="Timpa output yang sudah ada")
    bp.add_argument("--backup-dir", default=argparse.SUPPRESS)
    bp.set_defaults(func=cmd_backup_export)

    bp = bsub.add_parser("import", help="Impor backup dari ZIP portabel sebagai ID baru")
    bp.add_argument("archive", help="File arsip .zip")
    bp.add_argument("--backup-dir", default=argparse.SUPPRESS)
    bp.set_defaults(func=cmd_backup_import)

    bp = bsub.add_parser("undo", help="Undo backup (same as pypatch undo)")
    bp.add_argument("backup_ref", nargs="?", default=None, help="ID backup atau latest")
    bp.add_argument("--dry-run", action="store_true", help="Tampilkan rencana tanpa mengubah file")
    bp.add_argument("--force", action="store_true", help="Timpa perubahan setelah patch")
    bp.add_argument("--cleanup", action="store_true", help="Hapus backup setelah undo")
    bp.add_argument("--target", help="Trust anchor target direktori")
    bp.add_argument("--backup-dir", default=argparse.SUPPRESS)
    bp.set_defaults(func=cmd_undo)

    p = sub.add_parser("reverse", help="Balik arah patch (v1/v2)")
    p.add_argument("input", help="File .pypatch sumber")
    p.add_argument("output", nargs="?", default=None, help="File .pypatch hasil")
    p.add_argument("--force", action="store_true", help="Timpa output yang sudah ada")
    p.add_argument("--stdout", action="store_true", help="Kirim hasil ke stdout")
    p.set_defaults(func=cmd_reverse)

    p = sub.add_parser("info", help="Info format patch (versi, target, operasi, TAB)")
    p.add_argument("patch", help="File .pypatch")
    p.add_argument("--json", action="store_true", help="Output JSON stabil")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("convert", help="Konversi ke format lain")
    p.add_argument("patch", help="File .pypatch")
    p.add_argument("--to", choices=["unified"], default="unified", help="Format target (default: unified)")
    p.add_argument(
        "-d",
        "--dir",
        default=None,
        help="Direktori target untuk konteks unified diff "
        "(tanpa ini: zero-context, butuh `git apply --unidiff-zero`)",
    )
    p.set_defaults(func=cmd_convert)

    p = sub.add_parser("json", help="Output JSON untuk CI/integrasi")
    p.add_argument("patch", help="File .pypatch")
    p.set_defaults(func=cmd_json)

    return ap


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


def _emit_text(text: str) -> None:
    """Tulis output byte-identik (tidak terkena translasi newline Windows)."""
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(text.encode("utf-8"))
        buffer.flush()
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


def _print_error(message: str) -> None:
    print(c(f"❌ {message}", C.RED, sys.stderr), file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio()
    ap = build_parser()
    args = ap.parse_args(argv)

    try:
        version_arg = getattr(args, "version", None)
        format_version = getattr(args, "format_version", None)
        if version_arg not in (None, "tool"):
            if str(version_arg) not in ("1", "2"):
                raise PatchSyntaxError("Versi format generator harus 1 atau 2")
            format_version = int(version_arg)
        if args.custpatch is not None:
            args.format_version = format_version or 1
            return cmd_custom_patch(args)
        if version_arg is not None:
            print(f"pypatch {__version__}")
            return 0
        if not getattr(args, "func", None):
            ap.print_help()
            return 1
        return int(args.func(args) or 0)
    except PyPatchError as exc:
        _print_error(str(exc))
        return exc.exit_code
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except (OSError, ValueError):
            pass
        return 1
    except KeyboardInterrupt:
        _print_error("Dibatalkan.")
        return 130
    except OSError as exc:
        _print_error(f"Kesalahan I/O: {exc}")
        return 1
    except Exception as exc:  # fallback: jangan bocorkan traceback ke pengguna
        if os.environ.get("PYPATCH_DEBUG"):
            raise
        _print_error(f"Kesalahan internal: {exc}")
        return 1


# ---------------------------------------------------------------------------
# API kompatibilitas
# ---------------------------------------------------------------------------

def apply_block(block: FileBlock, target: Path, dry_run: bool = False) -> str:
    """API kompatibilitas untuk satu blok (tanpa backup)."""
    plan = build_plan(PyPatch(blocks=[block]), target)
    if plan.errors:
        _rel, message = plan.errors[0]
        raise PatchApplyError(message)
    change = plan.changes[0]
    if dry_run:
        return change.summary
    commit_plan(plan)
    return change.summary


if __name__ == "__main__":
    sys.exit(main())
