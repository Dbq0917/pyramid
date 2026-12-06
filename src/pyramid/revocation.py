"""Shared, persistent revocation tables for authentication tickets.

This module provides :class:`RevocationStore`, a file-backed registry that
lets every node of a deployment reject the same logged-out tickets and the
same users whose credentials were rotated.  It is intentionally independent
of the concrete ticket format: ticket identifiers are matched against the
raw cookie value, its SHA-256 fingerprint and its signature prefix, so both
current and previous-generation revocation tables can be connected.
"""

import csv
import hashlib
import io
import json
import logging
import os
import tempfile
import threading
import time as time_mod

from pyramid.util import text_

try:  # POSIX advisory locking; unavailable on Windows
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

logger = logging.getLogger(__name__)

REVOCATION_FORMAT = "pyramid-auth-revocation"
REVOCATION_VERSION = 2
REVOCATION_LEGACY_REASON = "legacy-revoked"
REVOCATION_LOGOUT_REASON = "logout"
REVOCATION_PASSWORD_REASON = "password-changed"

_TICKET_ID_KEYS = (
    "id",
    "ticket_id",
    "ticket",
    "ticketId",
    "token",
    "jti",
    "key",
    "digest",
    "signature",
    "value",
)
_USER_ID_KEYS = ("userid", "user_id", "user", "username")
_REASON_KEYS = ("reason", "type", "action", "event")
_TIME_KEYS = (
    "revoked_at",
    "revoked_time",
    "timestamp",
    "time",
    "created_at",
    "date",
)
_REVOKED_LIST_KEYS = (
    "revoked",
    "revoked_tickets",
    "revocations",
    "ticket_revocations",
    "tickets",
    "entries",
    "records",
    "items",
    "data",
)
_HEADER_ID_NAMES = {
    "id",
    "ticket_id",
    "ticket",
    "token",
    "jti",
    "key",
    "digest",
    "signature",
    "value",
    "ticketid",
}
_HEADER_USER_NAMES = {"userid", "user_id", "user", "username"}
_HEADER_REASON_NAMES = {"reason", "type", "action", "event"}
_HEADER_TIME_NAMES = {
    "revoked_at",
    "revoked_time",
    "timestamp",
    "time",
    "created_at",
    "date",
}


def ticket_fingerprint(ticket):
    """Return a stable opaque identifier for an auth-tkt cookie value."""
    value = text_(ticket).strip('"')
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def ticket_signature(ticket, hashalg="sha512"):
    """Return the leading signature prefix of an auth-tkt cookie value."""
    value = text_(ticket).strip('"')
    try:
        digest_size = hashlib.new(hashalg).digest_size
    except (ValueError, TypeError):
        digest_size = hashlib.new("sha512").digest_size
    return value[: digest_size * 2]


class RevocationStore:
    """Shared persistent revocation table for tickets and user generations.

    The table lives in a JSON file (``path``) that is shared by every node of
    a deployment (for example on a shared volume).  Each node keeps an
    in-memory copy and refreshes it when the file changes, so a revocation
    recorded on one node is immediately observed by every other node; a
    restarted node simply loads the file again.

    Two kinds of invalidation are tracked:

    * individual ticket identifiers (recorded by :meth:`revoke_ticket` when
      a user logs out);
    * per-user credential generations (bumped by :meth:`revoke_user` when a
      password changes).  Tickets issued afterwards carry the new generation
      and keep working, while every earlier ticket carries an older
      generation and is rejected.

    Tables left behind by an older generation are accepted: legacy JSON
    shapes and CSV/line oriented tables are normalized, and rows or fields
    that are missing receive defaults.  A file that genuinely cannot be
    parsed is preserved as a ``*.corrupt-<timestamp>`` copy and the store
    starts empty (fail open), so an unreadable table can never lock every
    user out.  Writes are atomic via a temp file and ``os.replace``, so a
    power loss mid-write never leaves a half-written table at the canonical
    path.

    When ``path`` is ``None`` the store is purely in-memory.
    """

    def __init__(self, path=None):
        self.path = None if path is None else os.fspath(path)
        self._lock = threading.RLock()
        self._tickets = {}
        self._users = {}
        self._alias_index = {}
        self._stat = None
        self.corrupt_path = None
        self.legacy_loaded = False
        self.load()

    # -- loading and refreshing -----------------------------------------

    def load(self):
        """Read (or re-read) the revocation table from disk."""
        with self._lock:
            self._tickets = {}
            self._users = {}
            self._alias_index = {}
            self.corrupt_path = None
            self.legacy_loaded = False
            if self.path is None:
                self._stat = None
                return self
            try:
                with open(self.path, "rb") as handle:
                    raw_bytes = handle.read()
            except FileNotFoundError:
                self._stat = self._stat_signature()
                return self
            except OSError as exc:
                logger.warning(
                    "could not read revocation table %r: %s; continuing "
                    "with an empty table",
                    self.path,
                    exc,
                )
                self._stat = self._stat_signature()
                return self
            try:
                raw_text = raw_bytes.decode("utf-8")
                tickets, users, legacy = self._parse_table(raw_text)
            except Exception as exc:  # never break authentication
                self._preserve_corrupt(raw_bytes, exc)
                self._stat = self._stat_signature()
                return self
            self._tickets = tickets
            self._users = users
            self.legacy_loaded = legacy
            self._rebuild_index()
            self._stat = self._stat_signature()
            return self

    reload = load

    def _refresh(self):
        if self.path is None:
            return
        signature = self._stat_signature()
        if signature != self._stat:
            self.load()

    def _stat_signature(self):
        try:
            stat_result = os.stat(self.path)
        except OSError:
            return None
        return (
            stat_result.st_dev,
            stat_result.st_ino,
            stat_result.st_mtime_ns,
            stat_result.st_size,
        )

    def _rebuild_index(self):
        index = {}
        for key, record in self._tickets.items():
            index[str(key)] = key
            for alias in record.get("aliases", ()):
                index[str(alias)] = key
        self._alias_index = index

    def _preserve_corrupt(self, raw_bytes, exc):
        preserved = None
        stamp = time_mod.strftime("%Y%m%d-%H%M%S")
        if self.path is not None:
            for suffix in range(1000):
                candidate = "{}.corrupt-{}{}".format(
                    self.path,
                    stamp,
                    "" if suffix == 0 else "-{}".format(suffix),
                )
                if not os.path.exists(candidate):
                    preserved = candidate
                    break
            try:
                with open(preserved, "wb") as handle:
                    handle.write(raw_bytes)
            except OSError:
                logger.exception(
                    "could not preserve unreadable revocation table %r",
                    self.path,
                )
                preserved = None
        self.corrupt_path = preserved
        logger.warning(
            "revocation table %r is unreadable (%s); the unreadable copy "
            "is preserved at %r and the store starts empty (fail-open)",
            self.path,
            exc,
            preserved,
        )

    # -- parsing legacy and current table formats ------------------------

    def _parse_table(self, raw_text):
        text = raw_text.strip()
        if not text:
            return {}, {}, False
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            data = None
        if data is not None:
            return self._parse_json(data)
        # A truncated or garbled JSON document is the power-loss case:
        # surface it as unreadable so the caller preserves it and fails open
        # instead of guessing a delimited layout from JSON fragments.
        if text[0] in "{[":
            raise ValueError("invalid JSON revocation table")
        return self._parse_delimited(text), {}, True

    def _parse_json(self, data):
        tickets = {}
        users = {}
        legacy = False
        if isinstance(data, dict) and data.get("format") == REVOCATION_FORMAT:
            version = int(data.get("version", 1) or 1)
            for key, record in (data.get("tickets") or {}).items():
                tickets[str(key)] = self._normalize_entry(
                    record, fallback_id=key
                )
            for key, record in (data.get("users") or {}).items():
                normalized = self._normalize_user(record, fallback_user=key)
                if normalized is not None:
                    users[str(key)] = normalized
            if version < REVOCATION_VERSION:
                legacy = True
            return tickets, users, legacy

        entries = self._collect_entries(data)
        for entry in entries:
            record = self._normalize_entry(entry)
            if record["id"]:
                tickets[record["id"]] = record
        if tickets:
            legacy = True

        if isinstance(data, dict):
            for user_key in (
                "users",
                "user_generations",
                "user_epochs",
                "credential_versions",
            ):
                user_map = data.get(user_key)
                if isinstance(user_map, dict):
                    for uid, record in user_map.items():
                        normalized = self._normalize_user(
                            record, fallback_user=uid
                        )
                        if normalized is not None:
                            users[str(uid)] = normalized
                    break
        return tickets, users, legacy

    @staticmethod
    def _collect_entries(data):
        if isinstance(data, (list, tuple)):
            return list(data)
        if not isinstance(data, dict):
            return [data]
        for list_key in _REVOKED_LIST_KEYS:
            value = data.get(list_key)
            if isinstance(value, (list, tuple)):
                return list(value)
        if any(key in data for key in _TICKET_ID_KEYS):
            return [data]
        if data and all(
            value is None or isinstance(value, (dict, str, int, float, bool))
            for value in data.values()
        ):
            entries = []
            for key, value in data.items():
                if isinstance(value, dict):
                    entry = dict(value)
                    entry.setdefault("id", key)
                else:
                    entry = {"id": key, "value": value}
                entries.append(entry)
            return entries
        return []

    def _normalize_entry(self, entry, fallback_id=None):
        if entry is None:
            entry = {}
        if isinstance(entry, (str, int, float, bool)):
            entry = {"id": entry}
        if not isinstance(entry, dict):
            entry = {"id": str(entry)}

        ticket_id = self._first_present(entry, _TICKET_ID_KEYS)
        if ticket_id is None and fallback_id is not None:
            ticket_id = fallback_id
        ticket_id = "" if ticket_id is None else str(ticket_id)

        userid = self._first_present(entry, _USER_ID_KEYS)
        reason = self._first_present(entry, _REASON_KEYS)
        revoked_at = self._first_present(entry, _TIME_KEYS)
        if userid == "":
            userid = None
        if reason == "":
            reason = None
        if revoked_at == "":
            revoked_at = None

        aliases = []
        raw_aliases = entry.get("aliases")
        if isinstance(raw_aliases, (list, tuple)):
            aliases.extend(
                str(alias) for alias in raw_aliases if alias is not None
            )
        for key in _TICKET_ID_KEYS[1:]:
            value = entry.get(key)
            if value is not None and str(value) != ticket_id:
                aliases.append(str(value))
        aliases = list(dict.fromkeys(alias for alias in aliases if alias))

        return {
            "id": ticket_id,
            "aliases": aliases,
            "userid": None if userid is None else str(userid),
            "reason": (
                str(reason) if reason is not None else REVOCATION_LEGACY_REASON
            ),
            "revoked_at": self._normalize_time(revoked_at),
            "source": str(entry.get("source") or "legacy"),
        }

    def _normalize_user(self, record, fallback_user=None):
        if isinstance(record, dict):
            generation = self._first_present(
                record,
                (
                    "generation",
                    "epoch",
                    "version",
                    "credential_version",
                    "counter",
                ),
            )
            reason = self._first_present(record, _REASON_KEYS)
            updated_at = self._first_present(record, _TIME_KEYS)
            if generation is None:
                return None
        elif isinstance(record, bool):
            return None
        elif isinstance(record, (int, float, str)):
            generation = record
            reason = REVOCATION_PASSWORD_REASON
            updated_at = None
        else:
            return None
        try:
            generation = int(generation)
        except (TypeError, ValueError):
            return None
        return {
            "userid": (
                str(fallback_user) if fallback_user is not None else None
            ),
            "generation": generation,
            "reason": str(reason) if reason is not None else None,
            "updated_at": self._normalize_time(updated_at),
            "source": (
                "legacy"
                if not isinstance(record, dict)
                else str(record.get("source") or "legacy")
            ),
        }

    @staticmethod
    def _first_present(mapping, keys):
        for key in keys:
            if key in mapping and mapping[key] is not None:
                return mapping[key]
        return None

    @staticmethod
    def _normalize_time(value):
        if value is None:
            return None
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, (int, float)):
            return float(value)
        try:
            return float(str(value).strip())
        except (TypeError, ValueError):
            return str(value)

    def _parse_delimited(self, text):
        lines = [
            line
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if not lines:
            return {}
        sample = "\n".join(lines)
        if any("," in line for line in lines):
            delimiter = ","
            skipinitialspace = False
        elif any("\t" in line for line in lines):
            delimiter = "\t"
            skipinitialspace = True
        elif any(";" in line for line in lines):
            delimiter = ";"
            skipinitialspace = True
        elif any("|" in line for line in lines):
            delimiter = "|"
            skipinitialspace = True
        elif any(len(line.split()) > 1 for line in lines):
            delimiter = " "
            skipinitialspace = True
        else:
            delimiter = ","
            skipinitialspace = False
        reader = csv.reader(
            io.StringIO(sample),
            delimiter=delimiter,
            skipinitialspace=skipinitialspace,
        )
        rows = [row for row in reader if any(cell.strip() for cell in row)]
        if not rows:
            return {}
        header = [cell.strip().lower() for cell in rows[0]]
        mapping = self._map_header(header)
        start = 1 if mapping is not None else 0
        tickets = {}
        for row in rows[start:]:
            if mapping is not None:
                entry = {
                    name: row[index] if index < len(row) else ""
                    for name, index in mapping.items()
                }
            else:
                entry = self._positional_row(row)
            record = self._normalize_entry(entry)
            if record["id"]:
                tickets[record["id"]] = record
        return tickets

    @staticmethod
    def _map_header(header):
        mapping = {}
        for index, name in enumerate(header):
            normalized = name.lower()
            if normalized in _HEADER_ID_NAMES and "id" not in mapping:
                mapping["id"] = index
            elif normalized in _HEADER_USER_NAMES:
                mapping["userid"] = index
            elif normalized in _HEADER_REASON_NAMES:
                mapping["reason"] = index
            elif normalized in _HEADER_TIME_NAMES:
                mapping["revoked_at"] = index
        return mapping if "id" in mapping else None

    @staticmethod
    def _positional_row(row):
        cells = [cell.strip() for cell in row]
        entry = {"id": cells[0]}
        if len(cells) >= 2:
            try:
                float(cells[1])
            except ValueError:
                entry["reason"] = cells[1]
            else:
                entry["revoked_at"] = cells[1]
        if len(cells) >= 3:
            entry["reason"] = cells[2]
        return entry

    # -- persistence -----------------------------------------------------

    def save(self):
        """Atomically persist the merged table to ``path``."""
        if self.path is None:
            return self
        with self._lock:
            directory = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(directory, exist_ok=True)
            lock_fd = self._acquire_file_lock(self.path)
            try:
                disk_tickets, disk_users = self._read_disk_merge_state()
                merged_tickets = dict(disk_tickets)
                merged_tickets.update(self._tickets)
                merged_users = dict(disk_users)
                for key, record in self._users.items():
                    old = merged_users.get(key)
                    if old is None or int(
                        record.get("generation", 0) or 0
                    ) >= int(old.get("generation", 0) or 0):
                        merged_users[key] = record
                payload = {
                    "format": REVOCATION_FORMAT,
                    "version": REVOCATION_VERSION,
                    "updated_at": time_mod.time(),
                    "tickets": merged_tickets,
                    "users": merged_users,
                }
                self._atomic_write_json(self.path, payload)
                self._tickets = merged_tickets
                self._users = merged_users
                self._rebuild_index()
                self._stat = self._stat_signature()
            finally:
                self._release_file_lock(lock_fd)
        return self

    @staticmethod
    def _acquire_file_lock(path):
        if fcntl is None:
            return None
        try:
            lock_fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT, 0o644)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            return lock_fd
        except OSError:
            logger.debug("could not acquire revocation lock for %r", path)
            return None

    @staticmethod
    def _release_file_lock(lock_fd):
        if lock_fd is None or fcntl is None:
            return
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)

    def _read_disk_merge_state(self):
        try:
            with open(self.path, "rb") as handle:
                raw = handle.read().decode("utf-8")
            tickets, users, _legacy = self._parse_table(raw)
            return tickets, users
        except (OSError, UnicodeDecodeError, ValueError):
            return {}, {}

    @staticmethod
    def _atomic_write_json(path, payload):
        directory = os.path.dirname(os.path.abspath(path))
        fd, tmp_path = tempfile.mkstemp(
            prefix="." + os.path.basename(path) + ".",
            suffix=".tmp",
            dir=directory,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(
                    payload,
                    handle,
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, path)
            try:
                dir_fd = os.open(directory, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    # -- mutation API ----------------------------------------------------

    def revoke_ticket(
        self,
        ticket,
        userid=None,
        reason=REVOCATION_LOGOUT_REASON,
        at=None,
        hashalg="sha512",
    ):
        """Record a specific auth-tkt cookie value as revoked."""
        value = text_(ticket).strip('"') if ticket is not None else ""
        key = ticket_fingerprint(value)
        aliases = {key}
        signature = ticket_signature(value, hashalg)
        if signature:
            aliases.add(signature)
        return self._revoke_key(
            key,
            aliases,
            userid=userid,
            reason=reason,
            at=at,
            source="runtime",
        )

    def revoke_id(
        self,
        ticket_id,
        userid=None,
        reason=REVOCATION_LOGOUT_REASON,
        at=None,
        aliases=(),
    ):
        """Record an externally identified ticket id as revoked."""
        key = str(ticket_id)
        alias_set = {key}
        alias_set.update(str(alias) for alias in aliases if alias is not None)
        return self._revoke_key(
            key,
            alias_set,
            userid=userid,
            reason=reason,
            at=at,
            source="runtime",
        )

    def _revoke_key(self, key, aliases, userid, reason, at, source):
        with self._lock:
            self._refresh()
            record = {
                "id": key,
                "aliases": sorted(alias for alias in aliases if alias != key),
                "userid": None if userid is None else str(userid),
                "reason": reason or REVOCATION_LOGOUT_REASON,
                "revoked_at": time_mod.time() if at is None else at,
                "source": source,
            }
            self._tickets[key] = record
            for alias in aliases:
                self._alias_index[str(alias)] = key
            self.save()
            return record

    @staticmethod
    def _user_key(userid):
        return str(userid)

    def user_generation(self, userid):
        """Return the current credential generation for ``userid``."""
        with self._lock:
            self._refresh()
            record = self._users.get(self._user_key(userid))
            if not record:
                return 0
            try:
                return int(record.get("generation", 0) or 0)
            except (TypeError, ValueError):
                return 0

    def get_user_generation(self, userid):
        return self.user_generation(userid)

    def revoke_user(self, userid, reason=REVOCATION_PASSWORD_REASON, at=None):
        """Bump ``userid``'s credential generation.

        Every ticket carrying an older generation becomes invalid; tickets
        issued after this call carry the new generation and remain valid.
        Returns the new generation.
        """
        key = self._user_key(userid)
        with self._lock:
            self._refresh()
            generation = self.user_generation(key) + 1
            record = {
                "userid": key,
                "generation": generation,
                "reason": reason or REVOCATION_PASSWORD_REASON,
                "updated_at": time_mod.time() if at is None else at,
                "source": "runtime",
            }
            self._users[key] = record
            self.save()
            return generation

    def invalidate_user(self, userid, **kwargs):
        return self.revoke_user(userid, **kwargs)

    # -- query API -------------------------------------------------------

    def check_ticket(
        self, ticket, userid=None, generation=None, hashalg="sha512"
    ):
        """Check a presented ticket.

        Returns ``(revoked, reason)`` where ``revoked`` is ``True`` when the
        ticket id is on the revocation table or its embedded user generation
        is older than the user's current generation.  Storage errors are
        logged and result in a fail-open ``(False, None)`` so the revocation
        subsystem can never take authentication down with it.
        """
        try:
            with self._lock:
                self._refresh()
                for candidate in self._ticket_candidates(ticket, hashalg):
                    record_key = self._alias_index.get(str(candidate))
                    if record_key is not None:
                        record = self._tickets.get(record_key) or {}
                        return True, record.get("reason") or "ticket-revoked"
                if userid is not None and generation is not None:
                    try:
                        embedded = int(generation)
                    except (TypeError, ValueError):
                        embedded = 0
                    if self.user_generation(userid) > embedded:
                        return True, REVOCATION_PASSWORD_REASON
                return False, None
        except Exception:  # availability over strict rejection
            logger.exception("revocation check failed; failing open")
            return False, None

    def is_ticket_revoked(self, ticket, hashalg="sha512"):
        revoked, _reason = self.check_ticket(ticket, hashalg=hashalg)
        return revoked

    def is_revoked(self, ticket, *args, **kwargs):
        return self.is_ticket_revoked(ticket, *args, **kwargs)

    def revoke(self, ticket, *args, **kwargs):
        return self.revoke_ticket(ticket, *args, **kwargs)

    def _ticket_candidates(self, ticket, hashalg):
        value = text_(ticket).strip('"') if ticket is not None else ""
        candidates = [
            value,
            ticket_fingerprint(value),
            ticket_signature(value, hashalg),
        ]
        return [candidate for candidate in candidates if candidate]

    @property
    def ticket_count(self):
        with self._lock:
            self._refresh()
            return len(self._tickets)

    @property
    def user_count(self):
        with self._lock:
            self._refresh()
            return len(self._users)

    def revoked_ticket_ids(self):
        with self._lock:
            self._refresh()
            return sorted(self._tickets)


RevocationList = RevocationStore
TicketRevocationStore = RevocationStore


__all__ = [
    "RevocationStore",
    "RevocationList",
    "TicketRevocationStore",
    "ticket_fingerprint",
    "ticket_signature",
    "REVOCATION_FORMAT",
    "REVOCATION_VERSION",
]
