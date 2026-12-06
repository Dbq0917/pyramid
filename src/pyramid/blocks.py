"""Block-based homepage composition with a shared, persistent cell store.

A content homepage is assembled from independent *blocks* (cells).  This
module replaces the old "concatenate HTML columns" pipeline with four
guarantees that map directly to the incidents such a site grows through:

1. **One shared batch everywhere.**  :class:`BlockStore` keeps the blocks in
   a single versioned JSON file (normally on a shared volume).  Atomic
   commits plus advisory file locking make every process/instance read the
   same snapshot; a write is observed on the next read because the store
   checks the file identity on every access.
2. **Survives restarts.**  Blocks are fsynced to disk and loaded again when
   a process starts.  A restarted backend never falls back to placeholders
   for content that was already saved.  Truncated/corrupt files are
   quarantined and the previous ``.bak`` is recovered automatically.
3. **Legacy HTML keeps working.**  :func:`decode_legacy_records` understands
   the old shape -- raw HTML stuffed into a single column, JSON/CSV/row
   dumps, double-encoded values and brace-only remnants (``{}``) -- and
   turns it into typed ``html`` blocks that render verbatim.
4. **One bad cell stays in its cell.**  :class:`PageComposer` renders each
   block through its own boundary; a failing renderer produces a fallback
   cell marked ``data-block-error`` while every other block and every form
   still renders.  Cell HTML is cached per block revision and
   :meth:`PageComposer.render_patch` returns only the cells whose revision
   changed, so adding the 200th block never reassembles the other 199.

``includeme`` wires HTML/JSON views and a small vanilla-JS client that
swaps only the changed ``[data-block-id]`` cell.
"""

from __future__ import annotations
import contextlib
import copy
import csv
import dataclasses
from html import escape as html_escape
import io
import json
import logging
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import time
from typing import Any, Callable

from pyramid.httpexceptions import (
    HTTPNotFound,
)
from pyramid.response import Response

try:  # POSIX advisory locking; unavailable on some platforms.
    import fcntl
except ImportError:  # pragma: no cover - Windows / exotic platforms
    fcntl = None

logger = logging.getLogger(__name__)

FORMAT_NAME = "pyramid-content-blocks"
FORMAT_VERSION = 1
STORE_FILENAME = "blocks-store.json"
BACKUP_SUFFIX = ".bak"
LOCK_SUFFIX = ".lock"

TYPE_HTML = "html"
TYPE_TEXT = "text"
TYPE_HEADING = "heading"
TYPE_FORM = "form"

KNOWN_TYPES = (TYPE_HTML, TYPE_TEXT, TYPE_HEADING, TYPE_FORM)

ID_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"
ID_RE = re.compile(rf"^{ID_PATTERN}$")
MAX_BLOCK_DATA_BYTES = 2 * 1024 * 1024
POLL_INTERVAL_MS = 4000

# Canonical / legacy field aliases.  The old CMS stored the rendered HTML in
# one column whose name varied between exports; the decoder accepts all of
# them (ASCII case-insensitive plus a few Chinese column names).
CONTENT_KEYS = (
    "html",
    "html_content",
    "htmlcontent",
    "raw_html",
    "markup",
    "content",
    "body",
    "text",
    "value",
    "payload",
    "column",
    "data",
    "rendered",
    "output",
    "fragment",
    "snippet",
    "html_block",
)
CONTENT_KEYS_CN = (
    "内容",
    "正文",
    "网页",
    "代码",
    "片段",
    "列内容",
    "html内容",
)
ID_KEYS = (
    "id",
    "block_id",
    "blockid",
    "block_key",
    "key",
    "slug",
    "name",
    "code",
    "identifier",
    "uid",
)
ID_KEYS_CN = ("标识", "编号", "块id", "块ID", "名称", "键")
POSITION_KEYS = (
    "position",
    "order",
    "sort",
    "seq",
    "sequence",
    "index",
    "col",
)
POSITION_KEYS_CN = ("顺序", "排序", "位置", "序号")
TYPE_KEYS = ("type", "kind", "block_type", "blocktype", "template", "renderer")
WRAPPER_KEYS = (
    "blocks",
    "rows",
    "items",
    "records",
    "entries",
    "data",
    "list",
)
META_KEYS = set(ID_KEYS + POSITION_KEYS + TYPE_KEYS)

ERROR_CELL_MESSAGE = "该内容块暂时无法显示"


class BlocksError(Exception):
    """Base class for every error raised by the block subsystem."""


class BlockValidationError(BlocksError):
    """A block payload or legacy record cannot be accepted."""

    def __init__(self, message: str, block_id: str | None = None) -> None:
        super().__init__(message)
        self.block_id = block_id


class BlockStoreError(BlocksError):
    """The persistent store cannot be read or written."""


class BlockRenderError(BlocksError):
    """A block renderer failed while producing its cell HTML."""

    def __init__(self, block_id: str, original: BaseException) -> None:
        super().__init__(f"rendering block {block_id!r} failed: {original!r}")
        self.block_id = block_id
        self.original = original


def escape_html(value: Any, *, quote: bool = True) -> str:
    """Escape a value for safe inclusion in HTML text or attributes."""
    return html_escape("" if value is None else str(value), quote=quote)


def sanitize_block_id(value: Any, fallback: str = "block") -> str:
    """Return a storage-safe block id derived from an arbitrary value."""
    text = str(value if value is not None else "").strip()
    text = re.sub(r"[^A-Za-z0-9_-]+", "-", text)
    text = text.strip("-_")
    if not text:
        text = fallback
    if not text[0].isalnum():
        text = "b" + text
    return text[:128]


def _coerce_int(value: Any, default: int | None = None) -> int | None:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(str(value).strip()))
        except (TypeError, ValueError):
            return default


def _alias_lookup(mapping: dict[str, Any], keys: tuple[str, ...]) -> Any:
    """Look up a key using exact, then case-insensitive, matching."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    lowered = {str(key).lower(): key for key in mapping}
    for key in keys:
        actual = lowered.get(key.lower())
        if actual is not None:
            return mapping[actual]
    return None


@dataclasses.dataclass
class Block:
    """One homepage cell: identity, type, structured data and version."""

    id: str
    type: str = TYPE_TEXT
    data: dict[str, Any] = dataclasses.field(default_factory=dict)
    position: int = 0
    revision: int = 1
    commit_revision: int = 0
    enabled: bool = True
    source: str = "editor"
    legacy: bool = False
    created_at: float = 0.0
    updated_at: float = 0.0

    def clone(self) -> "Block":
        return dataclasses.replace(self, data=copy.deepcopy(self.data))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "data": self.data,
            "position": int(self.position),
            "revision": int(self.revision),
            "commit_revision": int(self.commit_revision),
            "enabled": bool(self.enabled),
            "source": self.source,
            "legacy": bool(self.legacy),
            "created_at": float(self.created_at or 0.0),
            "updated_at": float(self.updated_at or 0.0),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Block":
        if not isinstance(raw, dict):
            raise BlockValidationError("block record must be a JSON object")
        block_id = str(raw.get("id") or "").strip()
        if not ID_RE.match(block_id):
            raise BlockValidationError(f"invalid block id {block_id!r}")
        data = raw.get("data")
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise BlockValidationError(
                f"block {block_id!r} data must be an object"
            )
        return cls(
            id=block_id,
            type=str(raw.get("type") or TYPE_TEXT),
            data=dict(data),
            position=_coerce_int(raw.get("position"), 0) or 0,
            revision=max(1, _coerce_int(raw.get("revision"), 1) or 1),
            commit_revision=max(
                0, _coerce_int(raw.get("commit_revision"), 0) or 0
            ),
            enabled=bool(raw.get("enabled", True)),
            source=str(raw.get("source") or "editor"),
            legacy=bool(raw.get("legacy", False)),
            created_at=float(raw.get("created_at") or 0.0),
            updated_at=float(raw.get("updated_at") or 0.0),
        )


def normalize_block_data(block_type: str, data: dict[str, Any] | None) -> dict:
    """Validate and canonicalize a block's structured payload."""
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise BlockValidationError("block data must be a JSON object")
    normalized = dict(data)

    if block_type == TYPE_HTML:
        content = _alias_lookup(data, CONTENT_KEYS[:3] + ("content",))
        normalized["html"] = "" if content is None else str(content)
    elif block_type == TYPE_TEXT:
        content = _alias_lookup(data, ("content", "text", "body", "value"))
        normalized["content"] = "" if content is None else str(content)
    elif block_type == TYPE_HEADING:
        title = _alias_lookup(data, ("title", "text", "content", "heading"))
        normalized["title"] = "" if title is None else str(title)
        level = _coerce_int(data.get("level"), 2) or 2
        normalized["level"] = max(1, min(6, level))
    elif block_type == TYPE_FORM:
        fields = data.get("fields") or []
        if not isinstance(fields, list):
            raise BlockValidationError("form block 'fields' must be a list")
        clean_fields: list[dict[str, Any]] = []
        for index, field in enumerate(fields):
            if not isinstance(field, dict):
                raise BlockValidationError(
                    f"form field #{index} must be an object"
                )
            name = str(field.get("name") or "").strip()
            if not ID_RE.match(name):
                raise BlockValidationError(
                    f"form field name {name!r} is not a valid identifier"
                )
            clean_field = dict(field)
            clean_field["name"] = name
            clean_field["label"] = str(field.get("label") or name)
            clean_field["type"] = str(field.get("type") or "text").lower()
            clean_field["required"] = bool(field.get("required", False))
            clean_fields.append(clean_field)
        normalized["fields"] = clean_fields
        normalized.setdefault("method", "post")
        normalized.setdefault("action", "#")
        normalized.setdefault("submit_label", "提交")

    encoded = json.dumps(normalized, ensure_ascii=False)
    if len(encoded.encode("utf-8")) > MAX_BLOCK_DATA_BYTES:
        raise BlockValidationError(
            f"block {block_type!r} data exceeds {MAX_BLOCK_DATA_BYTES} bytes"
        )
    return normalized


@dataclasses.dataclass
class BlockSnapshot:
    """An immutable-ish, ordered batch of blocks at one store revision."""

    revision: int
    blocks: list[Block]
    tombstones: list[dict[str, Any]] = dataclasses.field(default_factory=list)

    def ids(self) -> list[str]:
        return [block.id for block in self.blocks]


@dataclasses.dataclass
class BlockChanges:
    """Blocks and tombstones committed after a client's last revision."""

    revision: int
    changed_blocks: list[Block]
    deleted_ids: list[str]
    order: list[str]


@dataclasses.dataclass
class LegacyDecodeReport:
    """Result of decoding an old single-column block export."""

    blocks: list[Block] = dataclasses.field(default_factory=list)
    total: int = 0
    imported: int = 0
    with_content: int = 0
    placeholders: int = 0
    skipped: int = 0
    errors: list[str] = dataclasses.field(default_factory=list)


def is_brace_placeholder(value: str) -> bool:
    """True for the ``{}`` / ``{{}}`` remnants of a failed dict render."""
    stripped = value.strip()
    return bool(re.fullmatch(r"\{\s*\}|\{\{\s*\}\}", stripped))


def _try_json_unwrap(text: str) -> Any:
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        return None


def _extract_legacy_content(value: Any) -> tuple[str | None, bool]:
    """Return ``(html_content, is_brace_placeholder)`` from a legacy cell."""
    if value is None:
        return None, False
    if isinstance(value, str):
        if is_brace_placeholder(value):
            return "", True
        unwrapped = _try_json_unwrap(value)
        if unwrapped is not None:
            return _extract_legacy_content(unwrapped)
        return value, False
    if isinstance(value, dict):
        if not value:
            return "", True
        for key in CONTENT_KEYS + CONTENT_KEYS_CN:
            if key in value and value[key] is not None:
                content, placeholder = _extract_legacy_content(value[key])
                if content is not None:
                    return content, placeholder
        return None, False
    if isinstance(value, (list, tuple)):
        parts: list[str] = []
        placeholder = True
        for item in value:
            content, item_placeholder = _extract_legacy_content(item)
            if content:
                parts.append(content)
                placeholder = False
            elif not item_placeholder:
                placeholder = False
        return "\n".join(parts), placeholder and not parts
    return str(value), False


def _looks_like_id(value: Any) -> bool:
    text = str(value or "").strip()
    return (
        bool(text)
        and "<" not in text
        and len(text) <= 128
        and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", text))
    )


def _make_legacy_id(raw_id: Any, index: int, used: set[str]) -> str:
    candidate = sanitize_block_id(raw_id, fallback=f"legacy-{index:03d}")
    if raw_id is None or str(raw_id).strip() == "":
        candidate = f"legacy-{index:03d}"
    if candidate not in used:
        return candidate
    suffix = 2
    while f"{candidate}-{suffix}" in used:
        suffix += 1
    return f"{candidate}-{suffix}"


def _decode_dict_record(record: dict[str, Any], index: int) -> Block | None:
    raw_id = _alias_lookup(record, ID_KEYS + ID_KEYS_CN)
    position = _coerce_int(
        _alias_lookup(record, POSITION_KEYS + POSITION_KEYS_CN)
    )
    declared_type = _alias_lookup(record, TYPE_KEYS)

    content_value: Any = None
    for key in CONTENT_KEYS + CONTENT_KEYS_CN:
        found = _alias_lookup(record, (key,))
        if found is not None:
            content_value = found
            break

    if content_value is None:
        # Old exports sometimes used an unnamed single content column; take
        # the first string value that looks like HTML or is the longest.
        candidates: list[str] = []
        for key, value in record.items():
            if str(key).lower() in META_KEYS or key in ID_KEYS_CN:
                continue
            content, _placeholder = _extract_legacy_content(value)
            if content:
                candidates.append(content)
        if candidates:
            content_value = max(candidates, key=len)

    if content_value is None:
        return None
    content, placeholder = _extract_legacy_content(content_value)
    if content is None:
        return None

    data: dict[str, Any] = {"html": content}
    if placeholder:
        data["legacy_placeholder"] = True
    if declared_type:
        data["legacy_type"] = str(declared_type)
    data = normalize_block_data(TYPE_HTML, data)
    return Block(
        id=_make_legacy_id(raw_id, index, set()),  # uniqueness handled caller
        type=TYPE_HTML,
        data=data,
        position=position if position is not None else index,
        source="legacy",
        legacy=True,
    )


def _decode_sequence_record(record: list | tuple, index: int) -> Block | None:
    values = list(record)
    if not values:
        return None

    content: str | None = None
    placeholder = False
    raw_id: Any = None
    position: int | None = None

    html_like = [
        value
        for value in values
        if isinstance(value, str)
        and ("<" in value or is_brace_placeholder(value))
    ]
    if html_like:
        content, placeholder = _extract_legacy_content(max(html_like, key=len))
    else:
        strings = [value for value in values if isinstance(value, str)]
        if strings:
            content, placeholder = _extract_legacy_content(
                max(strings, key=len)
            )

    for value in values:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if position is None:
                position = int(value)
        elif (
            isinstance(value, str)
            and _looks_like_id(value)
            and value != content
        ):
            if raw_id is None:
                raw_id = value

    if content is None:
        return None
    data: dict[str, Any] = {"html": content}
    if placeholder:
        data["legacy_placeholder"] = True
    data = normalize_block_data(TYPE_HTML, data)
    return Block(
        id=_make_legacy_id(raw_id, index, set()),
        type=TYPE_HTML,
        data=data,
        position=position if position is not None else index,
        source="legacy",
        legacy=True,
    )


def decode_legacy_records(records: Any) -> LegacyDecodeReport:
    """Decode old-style block rows into normalized :class:`Block` objects.

    Accepted shapes:

    * a string (one raw HTML column value);
    * a list of strings (each is one legacy HTML block);
    * a list of ``(id, html)`` / ``(html,)`` / ``(position, id, html)`` rows;
    * a list of dicts using any of the legacy id/content column aliases;
    * a wrapper dict such as ``{"blocks": [...]}`` or a
      ``{"columns": [...], "rows": [[...]]}`` table dump;
    * JSON-encoded cell values (double encoding) and ``{}`` brace remnants.
    """
    report = LegacyDecodeReport()

    if isinstance(records, (str, bytes)):
        records = [
            (
                records.decode("utf-8", "replace")
                if isinstance(records, bytes)
                else records
            )
        ]
    if isinstance(records, dict):
        table = _table_dump_to_rows(records)
        if table is not None:
            records = table
        else:
            wrapped = None
            for key in WRAPPER_KEYS:
                value = records.get(key)
                if isinstance(value, list):
                    wrapped = value
                    break
            records = wrapped if wrapped is not None else [records]
    if not isinstance(records, (list, tuple)):
        raise BlockValidationError(
            "legacy records must be a list, dict or string"
        )

    used_ids: set[str] = set()
    for index, record in enumerate(records):
        block: Block | None = None
        try:
            if isinstance(record, Block):
                block = record.clone()
                block.legacy = True
                block.source = "legacy"
            elif isinstance(record, dict):
                block = _decode_dict_record(record, index)
            elif isinstance(record, (list, tuple)):
                block = _decode_sequence_record(record, index)
            elif record is None:
                block = None
            else:
                block = _decode_sequence_record([record], index)
        except BlockValidationError as exc:
            report.skipped += 1
            report.errors.append(f"record #{index}: {exc}")
            continue

        if block is None:
            report.skipped += 1
            report.errors.append(
                f"record #{index}: no recognizable content column"
            )
            continue

        # Re-check id uniqueness against the whole batch (decoders used an
        # empty set while building the candidate).
        block.id = _make_legacy_id(block.id, index, used_ids)
        used_ids.add(block.id)
        report.blocks.append(block)
        report.total += 1
        if block.data.get("legacy_placeholder"):
            report.placeholders += 1
        else:
            report.with_content += 1

    report.imported = len(report.blocks)
    return report


def _table_dump_to_rows(
    mapping: dict[str, Any],
) -> list[dict[str, Any]] | None:
    columns = mapping.get("columns")
    rows = mapping.get("rows")
    if isinstance(columns, list) and isinstance(rows, list):
        return [
            dict(zip([str(column) for column in columns], row))
            for row in rows
            if isinstance(row, (list, tuple))
        ]
    return None


def decode_legacy_file(path: str | Path) -> LegacyDecodeReport:
    """Load a legacy JSON/CSV/HTML export and decode it."""
    source = Path(path)
    suffix = source.suffix.lower()
    if suffix == ".json":
        return decode_legacy_records(
            json.loads(source.read_text(encoding="utf-8"))
        )
    if suffix == ".csv":
        text = source.read_text(encoding="utf-8-sig")
        reader = csv.DictReader(io.StringIO(text))
        fieldnames = reader.fieldnames or []
        header_map = {str(name): name for name in fieldnames}
        mapped = (
            _alias_lookup(header_map, CONTENT_KEYS + CONTENT_KEYS_CN)
            is not None
        )
        if mapped:
            return decode_legacy_records(list(reader))
        return decode_legacy_records(list(csv.reader(io.StringIO(text))))
    return decode_legacy_records(
        source.read_text(encoding="utf-8", errors="replace")
    )


def _atomic_write_json(
    path: Path, payload: dict[str, Any], *, fsync: bool = True
) -> None:
    """Write JSON via temp file + fsync + atomic rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())
        os.replace(temporary, path)
        if fsync:
            with contextlib.suppress(OSError):
                directory_fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise


class BlockStore:
    """Shared, persistent, revisioned collection of homepage blocks.

    With ``path=None`` the store is process-local (handy for tests and
    embedded use).  With a path every instance pointing at the same file --
    including processes on another machine that mount the same volume --
    observes the same committed batch.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        seed: list[Block | dict[str, Any]] | None = None,
        clock: Callable[[], float] = time.time,
        fsync: bool = True,
    ) -> None:
        self.path = Path(path) if path is not None else None
        self.clock = clock
        self.fsync = fsync
        self._lock = threading.RLock()
        self._blocks: dict[str, Block] = {}
        self._order: list[str] = []
        self._tombstones: list[dict[str, Any]] = []
        self._revision = 0
        self._stat_cache: tuple[Any, ...] | None = None
        self.recovery_notes: list[str] = []
        self.skipped_records: list[str] = []

        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._sync_from_disk(force=True)
        if seed is not None:
            self.replace_all(seed)

    # ------------------------------------------------------------------ #
    # File access and recovery
    # ------------------------------------------------------------------ #

    def _stat_key(self) -> tuple[Any, ...] | None:
        if self.path is None:
            return None
        try:
            stat_result = self.path.stat()
        except FileNotFoundError:
            return None
        return (
            stat_result.st_dev,
            stat_result.st_ino,
            stat_result.st_mtime_ns,
            stat_result.st_size,
        )

    @contextlib.contextmanager
    def _file_transaction(self):
        if self.path is None or fcntl is None:
            yield
            return
        lock_path = Path(str(self.path) + LOCK_SUFFIX)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _recover_corrupt(
        self, path: Path, exc: BaseException
    ) -> tuple[dict[str, Any] | None, list[str]]:
        notes = [
            f"block store {path} is unreadable ({exc!r}); quarantined the file"
        ]
        quarantine = Path(f"{path}.corrupt-{int(self.clock() * 1000)}")
        suffix = 2
        while quarantine.exists():
            quarantine = Path(
                f"{path}.corrupt-{int(self.clock() * 1000)}-{suffix}"
            )
            suffix += 1
        with contextlib.suppress(OSError):
            os.replace(path, quarantine)

        backup = Path(str(path) + BACKUP_SUFFIX)
        if backup.exists():
            try:
                envelope = json.loads(backup.read_text(encoding="utf-8"))
                if (
                    isinstance(envelope, dict)
                    and envelope.get("format") == FORMAT_NAME
                ):
                    block_count = len(envelope.get("blocks", []))
                    notes.append(
                        f"recovered {block_count} block(s) from {backup.name}"
                    )
                    _atomic_write_json(path, envelope, fsync=self.fsync)
                    return envelope, notes
                notes.append(f"backup {backup} is not a valid block store")
            except (
                OSError,
                json.JSONDecodeError,
                UnicodeDecodeError,
            ) as backup_exc:
                notes.append(f"backup {backup} is unusable: {backup_exc!r}")

        notes.append("starting with an empty block store")
        return None, notes

    def _load_envelope(self) -> tuple[dict[str, Any] | None, list[str]]:
        assert self.path is not None
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None, []
        except OSError as exc:
            return None, [f"cannot read block store {self.path}: {exc!r}"]

        try:
            envelope = json.loads(text)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            return self._recover_corrupt(self.path, exc)
        if (
            not isinstance(envelope, dict)
            or envelope.get("format") != FORMAT_NAME
        ):
            return self._recover_corrupt(
                self.path, BlockStoreError("missing format marker")
            )
        return envelope, []

    def _install_envelope(self, envelope: dict[str, Any]) -> None:
        self._revision = max(0, _coerce_int(envelope.get("revision"), 0) or 0)
        blocks: dict[str, Block] = {}
        order: list[str] = []
        for raw in envelope.get("blocks", []):
            try:
                block = Block.from_dict(raw)
            except BlockValidationError as exc:
                self.skipped_records.append(str(exc))
                logger.warning("skipping invalid block record: %s", exc)
                continue
            if block.id in blocks:
                continue
            blocks[block.id] = block
            order.append(block.id)
        self._blocks = blocks
        self._order = order
        tombstones = envelope.get("tombstones") or []
        self._tombstones = [
            dict(tombstone)
            for tombstone in tombstones
            if isinstance(tombstone, dict)
        ]

    def _reset_state(self) -> None:
        self._revision = 0
        self._blocks = {}
        self._order = []
        self._tombstones = []

    def _sync_from_disk(self, *, force: bool = False) -> None:
        if self.path is None:
            return
        key = self._stat_key()
        if not force and key == self._stat_cache:
            return
        with self._lock:
            key = self._stat_key()
            if not force and key == self._stat_cache:
                return
            envelope, notes = self._load_envelope()
            for note in notes:
                self.recovery_notes.append(note)
                logger.warning(note)
            if envelope is not None:
                self._install_envelope(envelope)
            else:
                self._reset_state()
            self._stat_cache = self._stat_key()

    def _envelope(self) -> dict[str, Any]:
        return {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "revision": self._revision,
            "blocks": [
                self._blocks[block_id].to_dict() for block_id in self._order
            ],
            "tombstones": list(self._tombstones),
        }

    def _commit_locked(self) -> None:
        if self.path is None:
            self._stat_cache = None
            return
        backup = Path(str(self.path) + BACKUP_SUFFIX)
        with contextlib.suppress(OSError):
            if self.path.exists():
                shutil.copyfile(self.path, backup)
        _atomic_write_json(self.path, self._envelope(), fsync=self.fsync)
        self._stat_cache = self._stat_key()

    def _normalize_positions(self) -> None:
        for index, block_id in enumerate(self._order):
            self._blocks[block_id].position = index

    # ------------------------------------------------------------------ #
    # Read API
    # ------------------------------------------------------------------ #

    @property
    def path_value(self) -> Path | None:
        return self.path

    def current_revision(self) -> int:
        with self._lock:
            self._sync_from_disk()
            return self._revision

    def order_ids(self) -> list[str]:
        with self._lock:
            self._sync_from_disk()
            return list(self._order)

    def snapshot(self) -> BlockSnapshot:
        with self._lock:
            self._sync_from_disk()
            return BlockSnapshot(
                revision=self._revision,
                blocks=[
                    self._blocks[block_id].clone() for block_id in self._order
                ],
                tombstones=list(self._tombstones),
            )

    def list_blocks(self, *, enabled_only: bool = False) -> list[Block]:
        with self._lock:
            self._sync_from_disk()
            return [
                self._blocks[block_id].clone()
                for block_id in self._order
                if not enabled_only or self._blocks[block_id].enabled
            ]

    def get_block(self, block_id: str) -> Block | None:
        with self._lock:
            self._sync_from_disk()
            block = self._blocks.get(str(block_id))
            return block.clone() if block is not None else None

    def changes_since(self, since_revision: int) -> BlockChanges:
        since = _coerce_int(since_revision, 0) or 0
        with self._lock:
            self._sync_from_disk()
            changed = [
                self._blocks[block_id].clone()
                for block_id in self._order
                if self._blocks[block_id].commit_revision > since
            ]
            deleted = [
                str(tombstone.get("id"))
                for tombstone in self._tombstones
                if (_coerce_int(tombstone.get("revision"), 0) or 0) > since
                and tombstone.get("id")
            ]
            return BlockChanges(
                revision=self._revision,
                changed_blocks=changed,
                deleted_ids=deleted,
                order=list(self._order),
            )

    def canonical_batch(self) -> str:
        """Return the canonical JSON of the current batch (consistency key)."""
        snapshot = self.snapshot()
        payload = {
            "revision": snapshot.revision,
            "blocks": [block.to_dict() for block in snapshot.blocks],
            "tombstones": snapshot.tombstones,
        }
        return json.dumps(
            payload, ensure_ascii=False, sort_keys=True, indent=2
        )

    # ------------------------------------------------------------------ #
    # Write API
    # ------------------------------------------------------------------ #

    def replace_all(
        self, blocks: list[Block | dict[str, Any]]
    ) -> BlockSnapshot:
        """Replace the whole batch in one commit (seeding/migration)."""
        with self._lock:
            new_blocks: dict[str, Block] = {}
            order: list[str] = []
            for index, item in enumerate(blocks):
                block = (
                    item if isinstance(item, Block) else Block.from_dict(item)
                )
                block.id = sanitize_block_id(block.id)
                if block.id in new_blocks:
                    raise BlockValidationError(
                        f"duplicate block id {block.id!r}", block.id
                    )
                block.position = index
                if block.revision < 1:
                    block.revision = 1
                new_blocks[block.id] = block
                order.append(block.id)
            self._blocks = new_blocks
            self._order = order
            self._tombstones = []
            self._revision = 1 if blocks else 0
            now = self.clock()
            for block in self._blocks.values():
                block.commit_revision = self._revision
                if not block.created_at:
                    block.created_at = now
                block.updated_at = now
            if self.path is not None:
                with self._file_transaction():
                    self._commit_locked()
            return self.snapshot()

    def upsert(
        self,
        block_id: str | None = None,
        *,
        block: Block | None = None,
        type: str = TYPE_TEXT,
        data: dict[str, Any] | None = None,
        position: int | None = None,
        enabled: bool = True,
        source: str = "editor",
        legacy: bool = False,
        now: float | None = None,
    ) -> Block:
        """Create or update one block and commit a new store revision."""
        if block is not None:
            block_id = block.id if block_id is None else block_id
            type = block.type
            data = block.data
            position = block.position
            enabled = block.enabled
            source = block.source
            legacy = block.legacy
        block_id = sanitize_block_id(
            block_id or f"block-{int(self.clock() * 1000)}"
        )
        now = self.clock() if now is None else now

        with self._lock:
            self._sync_from_disk()
            with self._file_transaction():
                self._sync_from_disk(force=True)
                existing = self._blocks.get(block_id)

                if existing is None:
                    clean_data = normalize_block_data(type, data)
                    new_block = Block(
                        id=block_id,
                        type=str(type or TYPE_TEXT),
                        data=clean_data,
                        enabled=bool(enabled),
                        source=source,
                        legacy=bool(legacy),
                        created_at=now,
                        updated_at=now,
                    )
                    self._blocks[block_id] = new_block
                    if position is None:
                        self._order.append(block_id)
                    else:
                        insert_at = max(
                            0, min(int(position), len(self._order))
                        )
                        self._order.insert(insert_at, block_id)
                else:
                    if block is not None:
                        existing.type = block.type
                        existing.data = normalize_block_data(
                            block.type, block.data
                        )
                        existing.enabled = block.enabled
                        existing.legacy = block.legacy
                    else:
                        existing.type = str(type or existing.type)
                        if data is not None:
                            existing.data = normalize_block_data(
                                existing.type, data
                            )
                        existing.enabled = bool(enabled)
                        existing.source = source
                        existing.legacy = bool(legacy) or existing.legacy
                    existing.revision += 1
                    existing.updated_at = now
                    if position is not None:
                        self._order.remove(block_id)
                        insert_at = max(
                            0, min(int(position), len(self._order))
                        )
                        self._order.insert(insert_at, block_id)

                self._normalize_positions()
                self._revision += 1
                target = self._blocks[block_id]
                target.commit_revision = self._revision
                self._commit_locked()
                return target.clone()

    def upsert_from_payload(
        self, block_id: str | None, payload: dict[str, Any]
    ) -> Block:
        """Upsert from an editor/API payload (JSON or decoded form)."""
        if not isinstance(payload, dict):
            raise BlockValidationError("payload must be an object")
        resolved_id = payload.get("id") or payload.get("block_id") or block_id
        block_type = str(payload.get("type") or TYPE_TEXT)
        data = payload.get("data")
        if isinstance(data, str):
            unwrapped = _try_json_unwrap(data)
            data = unwrapped if unwrapped is not None else {"content": data}
        if data is None:
            data = {}
            for key in ("html", "content", "text", "title", "body"):
                if key in payload:
                    data[key] = payload[key]
        position = _coerce_int(payload.get("position"))
        enabled = payload.get("enabled", True)
        if isinstance(enabled, str):
            enabled = enabled.lower() not in ("0", "false", "no", "off", "")
        return self.upsert(
            resolved_id,
            type=block_type,
            data=data,
            position=position,
            enabled=enabled,
            source=str(payload.get("source") or "editor"),
        )

    def delete_block(self, block_id: str) -> bool:
        block_id = str(block_id)
        with self._lock:
            self._sync_from_disk()
            with self._file_transaction():
                self._sync_from_disk(force=True)
                if block_id not in self._blocks:
                    return False
                del self._blocks[block_id]
                self._order.remove(block_id)
                self._normalize_positions()
                self._revision += 1
                self._tombstones.append(
                    {
                        "id": block_id,
                        "revision": self._revision,
                        "at": self.clock(),
                    }
                )
                self._commit_locked()
                return True

    def reorder(self, ordered_ids: list[str]) -> list[str]:
        """Set the column order in one commit; order is part of the patch."""
        with self._lock:
            self._sync_from_disk()
            requested = [str(block_id) for block_id in ordered_ids]
            if set(requested) != set(self._order) or len(requested) != len(
                self._order
            ):
                raise BlockValidationError(
                    "reorder must contain exactly the current block ids"
                )
            with self._file_transaction():
                self._sync_from_disk(force=True)
                if set(requested) != set(self._order):
                    raise BlockValidationError(
                        "block set changed while reordering; retry"
                    )
                self._order = requested
                self._normalize_positions()
                self._revision += 1
                self._commit_locked()
                return list(self._order)

    def import_legacy(
        self, records: Any, *, source_name: str = "legacy"
    ) -> LegacyDecodeReport:
        """Decode a legacy export and commit it as a batch of html blocks."""
        report = decode_legacy_records(records)
        with self._lock:
            self._sync_from_disk()
            with self._file_transaction():
                self._sync_from_disk(force=True)
                touched: list[Block] = []
                now = self.clock()
                for decoded in report.blocks:
                    existing = self._blocks.get(decoded.id)
                    if existing is not None:
                        existing.type = TYPE_HTML
                        existing.data = decoded.data
                        existing.source = source_name
                        existing.legacy = True
                        existing.revision += 1
                        existing.updated_at = now
                        touched.append(existing)
                    else:
                        decoded.position = len(self._order)
                        decoded.created_at = now
                        decoded.updated_at = now
                        self._blocks[decoded.id] = decoded
                        self._order.append(decoded.id)
                        touched.append(decoded)
                self._normalize_positions()
                self._revision += 1
                for block in touched:
                    block.commit_revision = self._revision
                self._commit_locked()
        return report


BlockRenderer = Callable[[Block, dict[str, Any]], str]


def render_html_block(block: Block, context: dict[str, Any]) -> str:
    """Render a legacy/trusted HTML block verbatim."""
    content = block.data.get("html")
    if content is None:
        content = block.data.get("content", "")
    return "" if content is None else str(content)


def render_text_block(block: Block, context: dict[str, Any]) -> str:
    content = block.data.get("content")
    if content is None:
        content = block.data.get("text", "")
    safe = escape_html(content)
    return f'<p class="block-text">{safe.replace("\n", "<br />")}</p>'


def render_heading_block(block: Block, context: dict[str, Any]) -> str:
    title = block.data.get("title", "")
    level = _coerce_int(block.data.get("level", 2), 2) or 2
    level = max(1, min(6, level))
    return (
        f'<h{level} class="block-heading block-heading--h{level}">'
        f"{escape_html(title)}</h{level}>"
    )


def _render_form_field(field: dict[str, Any]) -> str:
    name = escape_html(field.get("name", ""), quote=True)
    label = escape_html(field.get("label") or field.get("name", ""))
    field_type = str(field.get("type") or "text").lower()
    required = " required" if field.get("required") else ""
    placeholder = field.get("placeholder")
    placeholder_attr = (
        f' placeholder="{escape_html(placeholder, quote=True)}"'
        if placeholder
        else ""
    )
    field_id = f"field-{name}"

    if field_type == "textarea":
        value = escape_html(field.get("value", ""))
        control = (
            f'<textarea id="{field_id}" name="{name}"{placeholder_attr}'
            f'{required}>{value}</textarea>'
        )
    elif field_type == "select":
        options = []
        for option in field.get("options") or []:
            if isinstance(option, dict):
                option_value = option.get("value", option.get("label", ""))
                option_label = option.get("label", option_value)
                selected = " selected" if option.get("selected") else ""
            else:
                option_value = option_label = option
                selected = ""
            options.append(
                f'<option value="{escape_html(option_value, quote=True)}"'
                f"{selected}>{escape_html(option_label)}</option>"
            )
        control = (
            f'<select id="{field_id}" name="{name}"{required}>'
            f'{"".join(options)}</select>'
        )
    elif field_type in ("checkbox", "radio"):
        checked = " checked" if field.get("checked") else ""
        control = (
            f'<input id="{field_id}" type="{field_type}" name="{name}" '
            f'value="{escape_html(field.get("value", "1"), quote=True)}"'
            f"{checked}{required} />"
        )
    elif field_type == "hidden":
        control = (
            f'<input type="hidden" name="{name}" '
            f'value="{escape_html(field.get("value", ""), quote=True)}" />'
        )
    else:
        input_type = (
            field_type
            if field_type
            in {
                "text",
                "email",
                "tel",
                "url",
                "number",
                "password",
                "search",
                "date",
            }
            else {
                "text",
            }
        )
        value = field.get("value")
        value_attr = (
            f' value="{escape_html(value, quote=True)}"'
            if value is not None
            else ""
        )
        control = (
            f'<input id="{field_id}" type="{input_type}" name="{name}"'
            f'{placeholder_attr}{value_attr}{required} />'
        )

    label_html = f'<label for="{field_id}">{label}</label>' if label else ""
    return f'<div class="block-form__field">{label_html}{control}</div>'


def render_form_block(block: Block, context: dict[str, Any]) -> str:
    data = block.data
    action = escape_html(data.get("action", "#"), quote=True)
    method = escape_html(str(data.get("method") or "post").lower(), quote=True)
    submit_label = escape_html(data.get("submit_label") or "提交")
    csrf_token = context.get("csrf_token")
    csrf_html = (
        f'<input type="hidden" name="csrf_token" '
        f'value="{escape_html(csrf_token, quote=True)}" />'
        if csrf_token is not None
        else ""
    )
    fields_html = "".join(
        _render_form_field(field) for field in data.get("fields", [])
    )
    form_id = escape_html(block.id, quote=True)
    return (
        f'<form class="block-form" data-block-form="{form_id}" '
        f'action="{action}" method="{method}" novalidate>'
        f"{csrf_html}{fields_html}"
        '<button type="submit" class="block-form__submit">'
        f"{submit_label}</button>"
        f"</form>"
    )


DEFAULT_RENDERERS: dict[str, BlockRenderer] = {
    TYPE_HTML: render_html_block,
    TYPE_TEXT: render_text_block,
    TYPE_HEADING: render_heading_block,
    TYPE_FORM: render_form_block,
}


BLOCKS_CSS = """
.homepage{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));
 gap:1rem;align-items:start;}
.block-cell{min-width:0;border:1px solid #e3e6ea;border-radius:10px;
 padding:1rem 1.1rem;background:#fff;box-shadow:0 1px 2px rgba(20,30,50,.04);}
.block-cell--html{padding:0;border-color:transparent;box-shadow:none;}
.block-cell--html > *:first-child{margin-top:0;}
.block-cell--html > *:last-child{margin-bottom:0;}
.block-heading{margin:0 0 .5rem;font-size:1.15rem;line-height:1.4;}
.block-text{margin:0;line-height:1.7;color:#2b3445;white-space:normal;}
.block-cell--error{border-color:#f0b8b8;background:#fdf3f3;}
.block-cell__message{margin:0 0 .4rem;color:#9b2c2c;font-weight:600;}
.block-cell__detail{margin:0 0 .6rem;color:#744;
 font-size:.85rem;word-break:break-all;}
.block-cell__retry{font:inherit;font-size:.85rem;padding:.25rem .7rem;
 border:1px solid #d9a0a0;border-radius:6px;background:#fff;color:#9b2c2c;
 cursor:pointer;}
.block-form{display:grid;gap:.7rem;}
.block-form__field{display:grid;gap:.25rem;}
.block-form__field label{font-size:.9rem;color:#3a4356;}
.block-form input,.block-form textarea,.block-form select{
 font:inherit;padding:.45rem .55rem;border:1px solid #cbd2dc;border-radius:6px;
 width:100%;box-sizing:border-box;}
.block-form__submit{font:inherit;padding:.5rem 1rem;border:0;border-radius:6px;
 background:#2f6fed;color:#fff;cursor:pointer;justify-self:start;}
.site-header{padding:1.2rem 1.5rem;}
.site-header h1{margin:0;font-size:1.5rem;}
.homepage-wrap{padding:0 1.5rem 2rem;}
"""


BLOCKS_CLIENT_JS = r"""
(function () {
  "use strict";
  var root = document.querySelector("[data-homepage]");
  if (!root) { return; }
  var state = {
    revision:
      parseInt(root.getAttribute("data-page-revision") || "0", 10) || 0,
    timer: null,
    interval: window.BLOCKS_POLL_INTERVAL || 4000
  };

  function cellElement(id) {
    var selector = '[data-block-id="' + id + '"]';
    return root.querySelector(selector);
  }

  function mountCell(id, html) {
    var template = document.createElement("div");
    template.innerHTML = html;
    var node = template.firstElementChild;
    if (!node) { return null; }
    var existing = cellElement(id);
    if (existing) {
      existing.replaceWith(node);
    } else {
      root.appendChild(node);
    }
    return node;
  }

  function removeCell(id) {
    var existing = cellElement(id);
    if (existing && existing.parentNode === root) {
      existing.remove();
    }
  }

  function reorder(order) {
    if (!Array.isArray(order) || !order.length) { return; }
    var byId = {};
    Array.prototype.forEach.call(root.children, function (child) {
      var id = child.getAttribute && child.getAttribute("data-block-id");
      if (id) { byId[id] = child; }
    });
    order.forEach(function (id) {
      var node = byId[id];
      if (node) { root.appendChild(node); }
    });
  }

  function applyPatch(patch) {
    if (!patch || typeof patch !== "object") { return; }
    var cells = patch.cells || {};
    Object.keys(cells).forEach(function (id) {
      if (cells[id] === null) { removeCell(id); }
      else { mountCell(id, cells[id]); }
    });
    (patch.removed || []).forEach(removeCell);
    reorder(patch.order);
    if (typeof patch.revision === "number") {
      state.revision = patch.revision;
      root.setAttribute("data-page-revision", String(patch.revision));
    }
    try {
      root.dispatchEvent(new CustomEvent("blocks:patch", { detail: patch }));
    } catch (error) {
      /* older browsers: no event bus; the cell swap is already done */
    }
  }

  function poll() {
    fetch("/api/blocks/patch?since=" + encodeURIComponent(state.revision), {
      headers: { "Accept": "application/json" },
      credentials: "same-origin"
    })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("blocks patch HTTP " + response.status);
        }
        return response.json();
      })
      .then(applyPatch)
      .catch(function (error) {
        if (window && window.console) {
          console.warn("blocks patch failed:", error);
        }
      })
      .then(function () { schedule(); });
  }

  function schedule() {
    clearTimeout(state.timer);
    state.timer = setTimeout(poll, state.interval);
  }

  function saveBlock(id, payload) {
    return fetch("/api/blocks/" + encodeURIComponent(id), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify(payload || {}),
      credentials: "same-origin"
    })
      .then(function (response) { return response.json().then(function (body) {
        if (!response.ok || body.ok === false) {
          var message = (body && body.error)
            || ("save failed HTTP " + response.status);
          throw new Error(message);
        }
        applyPatch({ revision: body.revision, cells: (function () {
          var map = {}; map[body.block.id] = body.cell; return map;
        })(), order: body.order });
        return body;
      }); });
  }

  document.addEventListener("click", function (event) {
    var target = event.target;
    var retry = target && target.closest
      ? target.closest("[data-block-retry]")
      : null;
    if (!retry) { return; }
    var id = retry.getAttribute("data-block-retry");
    retry.disabled = true;
    fetch("/blocks/" + encodeURIComponent(id), {
      headers: { "Accept": "text/html" }
    })
      .then(function (response) {
        if (!response.ok) { throw new Error("cell HTTP " + response.status); }
        return response.text();
      })
      .then(function (html) { mountCell(id, html); })
      .catch(function (error) {
        retry.disabled = false;
        if (window && window.console) {
          console.warn("cell retry failed:", error);
        }
      });
  });

  document.addEventListener("visibilitychange", function () {
    if (document.hidden) { clearTimeout(state.timer); }
    else { poll(); }
  });

  window.BlocksClient = {
    applyPatch: applyPatch,
    saveBlock: saveBlock,
    poll: poll
  };
  schedule();
})();
"""


class PageComposer:
    """Render cells independently with per-revision caching and patches."""

    def __init__(
        self,
        store: BlockStore | None = None,
        *,
        renderers: dict[str, BlockRenderer] | None = None,
        debug: bool = False,
    ) -> None:
        self.store = store or BlockStore()
        self.renderers: dict[str, BlockRenderer] = dict(DEFAULT_RENDERERS)
        if renderers:
            self.renderers.update(renderers)
        self.debug = debug
        self._cell_cache: dict[tuple[str, int, str], str] = {}
        self.renderer_calls: dict[str, int] = {}
        self.cache_hits = 0
        self.errors: list[dict[str, Any]] = []
        self.last_stats: dict[str, int] = {}

    def register_renderer(
        self, block_type: str, renderer: BlockRenderer
    ) -> None:
        self.renderers[block_type] = renderer

    def _render_inner(self, block: Block) -> str:
        cache_key = (block.id, block.revision, block.type)
        cached = self._cell_cache.get(cache_key)
        if cached is not None:
            self.cache_hits += 1
            return cached
        renderer = self.renderers.get(block.type)
        self.renderer_calls[block.type] = (
            self.renderer_calls.get(block.type, 0) + 1
        )
        if renderer is None:
            raise BlockRenderError(
                block.id,
                KeyError(f"no renderer registered for {block.type!r}"),
            )
        inner = renderer(block, {"composer": self, "debug": self.debug})
        if not isinstance(inner, str):
            inner = str(inner)
        self._cell_cache[cache_key] = inner
        return inner

    def error_cell(self, block: Block, exc: BaseException) -> str:
        detail = ""
        if self.debug:
            detail = (
                '<p class="block-cell__detail">'
                f"{escape_html(repr(exc))}</p>"
            )
        block_id = escape_html(block.id, quote=True)
        block_type = escape_html(block.type, quote=True)
        message = escape_html(ERROR_CELL_MESSAGE)
        return (
            '<section class="block-cell block-cell--error" '
            f'id="cell-{block_id}" '
            f'data-block-id="{block_id}" '
            f'data-block-type="{block_type}" '
            f'data-block-revision="{block.revision}" '
            f'data-position="{block.position}" '
            'data-block-error="1" role="alert">'
            f'<div class="block-cell__fallback">'
            f'<p class="block-cell__message">{message}</p>'
            f"{detail}"
            f'<button type="button" class="block-cell__retry" '
            f'data-block-retry="{block_id}">重试</button>'
            f"</div></section>"
        )

    def cell_wrapper(self, block: Block, inner: str) -> str:
        block_id = escape_html(block.id, quote=True)
        block_type = escape_html(block.type, quote=True)
        classes = f"block-cell block-cell--{block_type}"
        return (
            f'<section class="{classes}" id="cell-{block_id}" '
            f'data-block-id="{block_id}" '
            f'data-block-type="{block_type}" '
            f'data-block-revision="{block.revision}" '
            f'data-position="{block.position}">{inner}</section>'
        )

    def render_cell(self, block: Block) -> str:
        """Render one cell; never raises for a broken block."""
        try:
            inner = self._render_inner(block)
        except Exception as exc:
            wrapped = (
                exc
                if isinstance(exc, BlockRenderError)
                else BlockRenderError(block.id, exc)
            )
            self.errors.append(
                {
                    "id": block.id,
                    "type": block.type,
                    "error": repr(wrapped.original),
                    "at": time.time(),
                }
            )
            logger.exception("block %r failed to render", block.id)
            return self.error_cell(block, wrapped.original)
        return self.cell_wrapper(block, inner)

    def _prune_cache(self, current_keys: set[tuple[str, int, str]]) -> None:
        for key in list(self._cell_cache):
            if key not in current_keys:
                del self._cell_cache[key]

    def render_page(self) -> str:
        """Render every enabled cell for the current batch."""
        snapshot = self.store.snapshot()
        self.errors = []
        calls_before = dict(self.renderer_calls)
        hits_before = self.cache_hits
        cells: list[str] = []
        current_keys: set[tuple[str, int, str]] = set()
        for block in snapshot.blocks:
            current_keys.add((block.id, block.revision, block.type))
            if block.enabled:
                cells.append(self.render_cell(block))
        self._prune_cache(current_keys)
        self.last_stats = {
            "blocks": len(snapshot.blocks),
            "cells": len(cells),
            "renderer_calls": sum(self.renderer_calls.values())
            - sum(calls_before.values()),
            "cache_hits": self.cache_hits - hits_before,
            "errors": len(self.errors),
            "revision": snapshot.revision,
        }
        return "\n".join(cells)

    def render_block_cell(self, block_id: str) -> str | None:
        block = self.store.get_block(block_id)
        if block is None or not block.enabled:
            return None
        return self.render_cell(block)

    def render_patch(self, since_revision: int = 0) -> dict[str, Any]:
        """Return only the cells changed after ``since_revision``."""
        changes = self.store.changes_since(since_revision)
        cells: dict[str, str | None] = {}
        removed: list[str] = list(changes.deleted_ids)
        for block in changes.changed_blocks:
            if block.enabled:
                cells[block.id] = self.render_cell(block)
            else:
                cells[block.id] = None
                removed.append(block.id)
        return {
            "revision": changes.revision,
            "since": _coerce_int(since_revision, 0) or 0,
            "cells": cells,
            "removed": removed,
            "order": changes.order,
        }

    def render_document(
        self, *, title: str = "内容站首页", lang: str = "zh-CN"
    ) -> str:
        page_cells = self.render_page()
        revision = self.store.current_revision()
        return (
            "<!doctype html>\n"
            f'<html lang="{escape_html(lang, quote=True)}">\n<head>\n'
            '<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, '
            'initial-scale=1">\n'
            f"<title>{escape_html(title)}</title>\n"
            f"<style>{BLOCKS_CSS}</style>\n"
            "</head>\n<body>\n"
            '<header class="site-header"><h1>'
            f"{escape_html(title)}</h1></header>\n"
            '<div class="homepage-wrap">\n'
            f'<main class="homepage" data-homepage '
            f'data-page-revision="{revision}">\n{page_cells}\n</main>\n'
            "</div>\n"
            '<script>' + BLOCKS_CLIENT_JS + "</script>\n"
            "</body>\n</html>\n"
        )


# --------------------------------------------------------------------------- #
# Pyramid integration
# --------------------------------------------------------------------------- #

STORE_ATTR = "blocks_store"
COMPOSER_ATTR = "blocks_composer"
SUBMISSIONS_ATTR = "blocks_form_submissions"


def set_block_store(registry: Any, store: BlockStore) -> None:
    """Attach a preconfigured store to a Pyramid registry."""
    setattr(registry, STORE_ATTR, store)
    if hasattr(registry, COMPOSER_ATTR):
        delattr(registry, COMPOSER_ATTR)


def get_block_store(request: Any) -> BlockStore:
    registry = request.registry
    store = getattr(registry, STORE_ATTR, None)
    if isinstance(store, BlockStore):
        return store
    settings = getattr(registry, "settings", {}) or {}
    path = settings.get("blocks.store_path") or os.environ.get(
        "PYRAMID_BLOCKS_STORE"
    )
    store = BlockStore(path or STORE_FILENAME)
    setattr(registry, STORE_ATTR, store)
    return store


def get_composer(request: Any) -> PageComposer:
    registry = request.registry
    composer = getattr(registry, COMPOSER_ATTR, None)
    if isinstance(composer, PageComposer):
        return composer
    settings = getattr(registry, "settings", {}) or {}
    composer = PageComposer(
        get_block_store(request),
        debug=bool(settings.get("blocks.debug", False)),
    )
    setattr(registry, COMPOSER_ATTR, composer)
    return composer


def _payload_from_request(request: Any) -> dict[str, Any]:
    content_type = request.content_type or ""
    if "application/json" in content_type:
        body = request.body or b""
        if not body.strip():
            return {}
        try:
            payload = json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise BlockValidationError(f"invalid JSON body: {exc}") from exc
        if not isinstance(payload, dict):
            raise BlockValidationError("JSON body must be an object")
        return payload
    payload = {key: value for key, value in request.POST.items()}
    raw_data = payload.get("data")
    if isinstance(raw_data, str) and raw_data.strip():
        unwrapped = _try_json_unwrap(raw_data)
        if isinstance(unwrapped, dict):
            payload["data"] = unwrapped
    return payload


def homepage_view(request: Any) -> Response:
    composer = get_composer(request)
    return Response(
        composer.render_document(),
        content_type="text/html; charset=utf-8",
    )


def block_cell_view(request: Any) -> Response:
    composer = get_composer(request)
    html = composer.render_block_cell(request.matchdict["block_id"])
    if html is None:
        raise HTTPNotFound("block not found or disabled")
    return Response(html, content_type="text/html; charset=utf-8")


def blocks_patch_view(request: Any) -> Response:
    composer = get_composer(request)
    since = _coerce_int(request.GET.get("since", "0"), 0) or 0
    patch = composer.render_patch(since)
    return Response(
        json.dumps(patch, ensure_ascii=False),
        content_type="application/json; charset=utf-8",
    )


def block_upsert_view(request: Any) -> Response:
    store = get_block_store(request)
    try:
        payload = _payload_from_request(request)
        block = store.upsert_from_payload(
            request.matchdict.get("block_id"), payload
        )
    except BlockValidationError as exc:
        return Response(
            json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False),
            status=400,
            content_type="application/json; charset=utf-8",
        )
    composer = get_composer(request)
    cell = composer.render_cell(block)
    body = {
        "ok": True,
        "block": block.to_dict(),
        "revision": store.current_revision(),
        "order": store.order_ids(),
        "cell": cell,
    }
    return Response(
        json.dumps(body, ensure_ascii=False),
        content_type="application/json; charset=utf-8",
    )


def form_submit_view(request: Any) -> Response:
    store = get_block_store(request)
    form_id = request.matchdict["form_id"]
    block = store.get_block(form_id)
    if block is None or block.type != TYPE_FORM:
        raise HTTPNotFound("form block not found")
    try:
        payload = _payload_from_request(request)
    except BlockValidationError as exc:
        return Response(
            json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False),
            status=400,
            content_type="application/json; charset=utf-8",
        )
    submitted = {
        field["name"]: payload.get(
            field["name"], request.POST.get(field["name"], "")
        )
        for field in block.data.get("fields", [])
    }
    errors = {
        field["name"]: "该字段为必填项"
        for field in block.data.get("fields", [])
        if field.get("required")
        and not str(submitted.get(field["name"]) or "").strip()
    }
    if errors:
        return Response(
            json.dumps({"ok": False, "errors": errors}, ensure_ascii=False),
            status=422,
            content_type="application/json; charset=utf-8",
        )
    submissions = getattr(request.registry, SUBMISSIONS_ATTR, None)
    if submissions is None:
        submissions = []
        setattr(request.registry, SUBMISSIONS_ATTR, submissions)
    submissions.append(
        {"form_id": form_id, "values": submitted, "at": time.time()}
    )
    return Response(
        json.dumps(
            {
                "ok": True,
                "form_id": form_id,
                "values": submitted,
                "message": "提交成功",
            },
            ensure_ascii=False,
        ),
        content_type="application/json; charset=utf-8",
    )


def blocks_client_js_view(request: Any) -> Response:
    return Response(
        BLOCKS_CLIENT_JS, content_type="application/javascript; charset=utf-8"
    )


def includeme(config: Any) -> None:
    """Register the homepage block routes and views.

    Settings:

    * ``blocks.store_path`` -- path to the shared JSON store (defaults to
      ``blocks-store.json`` in the process working directory);
    * ``blocks.debug`` -- include renderer exception detail in error cells.
    """
    config.add_route("homepage", "/")
    config.add_view(homepage_view, route_name="homepage")

    config.add_route("block_cell", "/blocks/{block_id}")
    config.add_view(block_cell_view, route_name="block_cell")

    config.add_route("blocks_client_js", "/blocks-client.js")
    config.add_view(blocks_client_js_view, route_name="blocks_client_js")

    config.add_route("blocks_patch", "/api/blocks/patch")
    config.add_view(blocks_patch_view, route_name="blocks_patch")

    config.add_route("block_upsert", "/api/blocks/{block_id}")
    config.add_view(
        block_upsert_view,
        route_name="block_upsert",
        request_method=("POST", "PUT"),
    )

    config.add_route("form_submit", "/forms/{form_id}/submit")
    config.add_view(
        form_submit_view, route_name="form_submit", request_method="POST"
    )


__all__ = [
    "BLOCKS_CLIENT_JS",
    "BLOCKS_CSS",
    "Block",
    "BlockChanges",
    "BlockRenderError",
    "BlockSnapshot",
    "BlockStore",
    "BlockValidationError",
    "BlocksError",
    "LegacyDecodeReport",
    "PageComposer",
    "decode_legacy_file",
    "decode_legacy_records",
    "escape_html",
    "form_submit_view",
    "get_block_store",
    "get_composer",
    "homepage_view",
    "includeme",
    "is_brace_placeholder",
    "normalize_block_data",
    "render_form_block",
    "render_heading_block",
    "render_html_block",
    "render_text_block",
    "sanitize_block_id",
    "set_block_store",
]
