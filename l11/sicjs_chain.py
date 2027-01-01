"""SIC-JS 4.1 (SICJS-4.1-FR-002 frozen) hash-chained ledger for L11 Semantic OS.

Delegates all schema checks, canonicalization (SICJS-C14N-1), hashing, and
fail-closed chain verification to the verbatim frozen `sicjs41_vendor` module
(schema sha256: 23c15b4c758a1c48d1631e2c4c499b822ef2a3905fb67b00ea64d32f2ac56ca7).
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import re
import threading
import uuid
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

from . import sicjs41_vendor as _sicjs
from .models import RunContext, RunStatus

_TASK_ID_RE = re.compile(r"^(?:[A-Z]+-)?[A-Z]{1,2}-[1-9][0-9]{0,2}$")
_EXT_ID_RE = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+/[a-z][a-z0-9-]*$")
_TYPED_LINK_TYPE_RE = re.compile(r"^[a-z][a-z0-9-]*:[A-Za-z][A-Za-z0-9._/-]*$")
_SUBTRACK_CODE_RE = re.compile(r"^[A-Z]{1,2}$")
_TIER_ORDER = {"L0": 0, "L1": 1, "L2": 2}
_TIER_RE = re.compile(r"\bbrscp_tier=(L[012])\b")
_SIMULATED_VERIFIER_PREFIXES = ("mock://", "mock-reviewer://", "sim://", "simulated://")

# Strict allowlist of neutral informational link types callers may supply (D-05 丙4).
# All other link types (including any approval, authorization, review, acceptance,
# endorsement, ownership, verification, or subtask_of assertions) are REJECTED.
ALLOWED_CALLER_LINK_TYPES = frozenset({
    "sic:references",
    "sic:relates_to",
    "sic:depends_on",
    "sic:context_for",
    "sic:derived_from",
})

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: Dict[str, threading.Lock] = {}


def _get_path_thread_lock(abs_path: str) -> threading.Lock:
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(abs_path)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[abs_path] = lock
        return lock


def _is_simulated_verifier(ref: str) -> bool:
    low = str(ref).strip().lower()
    return (
        low.startswith(_SIMULATED_VERIFIER_PREFIXES)
        or low.startswith("mock")
        or "/mock" in low
    )


def _normalize_task_id(raw_id: Optional[str], fallback_seq: int) -> str:
    if raw_id and _TASK_ID_RE.match(raw_id):
        return raw_id
    serial = max(1, min(fallback_seq, 999))
    return f"LOS-RN-{serial}"


def _ordered_packet(packet: Dict[str, Any]) -> Dict[str, Any]:
    """Maintain canonical SIC-JS 4.1 top-level key order."""
    ordered: Dict[str, Any] = {}
    for key in _sicjs.TOP_ORDER:
        if key in packet:
            ordered[key] = packet[key]
    for key, val in packet.items():
        if key not in ordered:
            ordered[key] = val
    return ordered


class SICJSChainLedger:
    """Append-only, fail-closed SIC-JS 4.1 hash-chained ledger.

    Concurrency guarantee:
      - In-process multi-thread safety (including multiple `SICJSChainLedger`
        instances pointing at the same file) is enforced via a process-wide
        per-path `threading.Lock`.
      - Cross-process safety (concurrent OS processes minting subtrack IDs or
        appending packets to the same ledger file) relies on POSIX `fcntl.flock`
        and is guaranteed on **POSIX platforms (Linux/macOS) ONLY**. On
        non-POSIX platforms where `fcntl` is unavailable, only single-process
        writers are supported.
    """

    def __init__(
        self,
        log_path: str,
        *,
        agent_name: str = "L11Runtime",
        model_name: str = "l11-semantic-os",
        identity_ref: Optional[str] = None,
        context_label: str = "l11-semantic-os",
        tz_hours: int = 8,
        require_approval_prefix: Optional[str] = "user://",
        approval_verifier: Optional[Callable[[List[str], List[str]], bool]] = None,
    ) -> None:
        self.log_path = log_path
        self.agent_name = agent_name
        self.model_name = model_name
        self.identity_ref = identity_ref or f"agent://l11/{agent_name}"
        self.context_label = context_label
        self.tz_hours = tz_hours
        self.require_approval_prefix = require_approval_prefix
        # P1-d: Without a trusted out-of-band approval_verifier callback (e.g.
        # cryptographic or operator-boundary proof wired in Phase 4), plain
        # strings in approval_refs/verifier_refs can NEVER certify completed or
        # independently_verified.
        self._approval_verifier = approval_verifier
        self._abs_log_path = os.path.abspath(log_path)
        self._reservation_path = f"{self._abs_log_path}.subtracks.json"
        self._lock_path = f"{self._abs_log_path}.lock"
        self._path_thread_lock = _get_path_thread_lock(self._abs_log_path)
        # Verify frozen embedded schema at construction time (fail-closed)
        _sicjs.schema_bytes()
        parent = os.path.dirname(self._abs_log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    @contextlib.contextmanager
    def _acquire_ledger_lock(self) -> Iterator[None]:
        """Acquire process-wide thread lock + POSIX `fcntl.flock` file lock (cross-process safe on POSIX only)."""
        with self._path_thread_lock:
            parent = os.path.dirname(self._lock_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self._lock_path, "a+", encoding="utf-8") as lock_fh:
                if fcntl is not None:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    if fcntl is not None:
                        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def is_valid_task_id(raw_id: Optional[str]) -> bool:
        """Return True iff `raw_id` matches the frozen SIC-JS 4.1 task.id regex."""
        return bool(raw_id and _TASK_ID_RE.match(raw_id))

    @property
    def schema_sha256(self) -> str:
        return _sicjs.SCHEMA_SHA256

    @property
    def issuance_id(self) -> str:
        return _sicjs.ISSUANCE

    def read_entries(self) -> List[Dict[str, Any]]:
        return _sicjs.read_log(self.log_path)

    def _read_reservations(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.isfile(self._reservation_path):
            return {}
        try:
            with open(self._reservation_path, encoding="utf-8") as fh:
                data = json.load(fh)
            reserved = data.get("reserved") if isinstance(data, dict) else None
            return dict(reserved) if isinstance(reserved, dict) else {}
        except (OSError, ValueError, TypeError):
            return {}

    def _write_reservations(self, reserved: Dict[str, Dict[str, Any]]) -> None:
        tmp_path = f"{self._reservation_path}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
        payload = {"schema": "l11-subtrack-reservations/1", "reserved": reserved}
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, sort_keys=True, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self._reservation_path)

    def has_task_id(self, task_id: Optional[str]) -> bool:
        """Return True iff `task_id` has been recorded in at least one ledger packet."""
        if not self.is_valid_task_id(task_id):
            return False
        for row in self.read_entries():
            pkt = row.get("packet")
            if isinstance(pkt, dict):
                t = pkt.get("task")
                if isinstance(t, dict) and t.get("id") == task_id:
                    return True
        return False

    def get_high_water_tier(self, task_id: Optional[str]) -> Optional[str]:
        """Return the highest persisted BRSCP tier recorded for `task_id`, if any."""
        if not self.is_valid_task_id(task_id):
            return None
        highest: Optional[str] = None
        for row in self.read_entries():
            pkt = row.get("packet")
            if not isinstance(pkt, dict):
                continue
            task = pkt.get("task")
            if not isinstance(task, dict) or task.get("id") != task_id:
                continue
            state = pkt.get("state")
            action_text = state.get("current_action", "") if isinstance(state, dict) else ""
            match = _TIER_RE.search(str(action_text))
            if match:
                tier = match.group(1)
                if highest is None or _TIER_ORDER[tier] > _TIER_ORDER[highest]:
                    highest = tier
        return highest

    def _extract_parent_task_ids(self, entries: List[Dict[str, Any]]) -> Dict[str, str]:
        """Map child task.id -> parent task.id from system-generated `sic:subtask_of` links."""
        parents: Dict[str, str] = {}
        for row in entries:
            pkt = row.get("packet")
            if not isinstance(pkt, dict):
                continue
            task = pkt.get("task")
            rel = pkt.get("relation")
            if not (isinstance(task, dict) and isinstance(rel, dict)):
                continue
            tid = task.get("id")
            if not isinstance(tid, str) or tid in parents:
                continue
            for link in rel.get("links") or []:
                if (
                    isinstance(link, dict)
                    and link.get("type") == "sic:subtask_of"
                    and isinstance(link.get("target_ref"), str)
                    and link["target_ref"].startswith("task://")
                ):
                    pt = link["target_ref"][len("task://"):]
                    if self.is_valid_task_id(pt):
                        parents[tid] = pt
                        break
        return parents

    def get_effective_high_water_tier(
        self,
        task_id: Optional[str],
        parent_task_id: Optional[str] = None,
    ) -> Optional[str]:
        """Return max persisted BRSCP tier across `task_id` and its entire ancestor lineage (D-05 丁)."""
        entries = self.read_entries()
        parent_map = self._extract_parent_task_ids(entries)
        # Also include reserved parent links (for pre-created subtracks not yet executed)
        for cid, meta in self._read_reservations().items():
            pt = meta.get("parent_task_id") if isinstance(meta, dict) else None
            if cid not in parent_map and self.is_valid_task_id(pt):
                parent_map[cid] = pt

        lineage: List[str] = []
        seen = set()
        queue = [t for t in (task_id, parent_task_id) if self.is_valid_task_id(t)]
        while queue:
            cur = queue.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            lineage.append(cur)
            anc = parent_map.get(cur)
            if anc and anc not in seen:
                queue.append(anc)

        if not lineage:
            return None

        lineage_set = set(lineage)
        highest: Optional[str] = None
        for row in entries:
            pkt = row.get("packet")
            if not isinstance(pkt, dict):
                continue
            task = pkt.get("task")
            if not isinstance(task, dict) or task.get("id") not in lineage_set:
                continue
            state = pkt.get("state")
            action_text = state.get("current_action", "") if isinstance(state, dict) else ""
            match = _TIER_RE.search(str(action_text))
            if match:
                tier = match.group(1)
                if highest is None or _TIER_ORDER[tier] > _TIER_ORDER[highest]:
                    highest = tier
        return highest

    def _mint_subtrack_task_id_unlocked(self, parent_task_id: str, *, code: str = "ST") -> str:
        """Internal unlocked minting helper; callers MUST hold `_acquire_ledger_lock()`."""
        if not self.is_valid_task_id(parent_task_id):
            raise ValueError(f"Invalid parent_task_id for SIC-JS 4.1: {parent_task_id!r}")
        if not _SUBTRACK_CODE_RE.match(code):
            raise ValueError(f"Subtrack code must be 1-2 uppercase ASCII letters: {code!r}")
        if not self.has_task_id(parent_task_id):
            raise ValueError(
                f"Parent task_id {parent_task_id!r} not found in ledger; "
                "refusing to mint orphan subtrack (D-05 丙3)."
            )

        parts = parent_task_id.split("-")
        prefix = f"{parts[0]}-{code}-" if len(parts) == 3 else f"{code}-"

        reserved = self._read_reservations()
        used_ids = set(reserved.keys())
        max_serial = 0

        def _scan_id(tid: str) -> None:
            nonlocal max_serial
            used_ids.add(tid)
            if tid.startswith(prefix):
                tail = tid[len(prefix):]
                if tail.isdigit():
                    max_serial = max(max_serial, int(tail))

        for tid in list(reserved.keys()):
            _scan_id(tid)
        for row in self.read_entries():
            pkt = row.get("packet")
            if not isinstance(pkt, dict):
                continue
            task = pkt.get("task")
            if isinstance(task, dict) and isinstance(task.get("id"), str):
                _scan_id(task["id"])

        serial = max_serial + 1
        while serial <= 999:
            candidate = f"{prefix}{serial}"
            if candidate != parent_task_id and candidate not in used_ids:
                reserved[candidate] = {"parent_task_id": parent_task_id}
                self._write_reservations(reserved)
                return candidate
            serial += 1
        raise ValueError(f"Exhausted SIC-JS 4.1 subtrack serial range (1-999) for prefix {prefix!r}")

    def mint_subtrack_task_id(self, parent_task_id: str, *, code: str = "ST") -> str:
        """Allocate and persistently reserve a fresh monotonic child task.id (D-05 丙1 & 丙3).

        Cross-thread AND cross-process safe via process-wide thread lock + OS
        file lock (`fcntl.flock`). Rejects parent_task_id values not present in
        this ledger (丙3) and persists the reservation atomically before returning.
        """
        with self._acquire_ledger_lock():
            return self._mint_subtrack_task_id_unlocked(parent_task_id, code=code)

    @staticmethod
    def _is_allowed_caller_link_type(ltype: str) -> bool:
        return ltype.lower() in ALLOWED_CALLER_LINK_TYPES

    @classmethod
    def _process_caller_links(
        cls,
        caller_links: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], List[str]]:
        """Filter caller-supplied relation_links via a strict allowlist (D-05 丙4).

        ONLY neutral informational link types in `ALLOWED_CALLER_LINK_TYPES`
        (e.g. `sic:references`) are accepted, and they are always tagged
        `caller_asserted` / `caller-asserted://request`. Every other link type
        (approval, authorization, review, acceptance, ownership, endorsement,
        verification, subtask_of, or arbitrary custom types) is REJECTED.
        """
        accepted: List[Dict[str, Any]] = []
        rejected: List[str] = []
        for item in caller_links:
            if not isinstance(item, dict):
                continue
            ltype_raw = item.get("type")
            target = item.get("target_ref")
            if not isinstance(ltype_raw, str):
                rejected.append(str(ltype_raw or "<invalid_type>"))
                continue
            ltype = ltype_raw.lower()
            if not _TYPED_LINK_TYPE_RE.match(ltype):
                rejected.append(ltype_raw or "<invalid_type>")
                continue
            if not (isinstance(target, str) and target):
                rejected.append(f"{ltype_raw}:<empty_target>")
                continue
            if not cls._is_allowed_caller_link_type(ltype):
                rejected.append(f"{ltype_raw}->{target}")
                continue

            orig_source = item.get("source_ref")
            if isinstance(orig_source, str) and orig_source:
                src = orig_source if orig_source.startswith("caller-asserted:") else f"caller-asserted:{orig_source}"
            else:
                src = "caller-asserted://request"

            orig_ttype = item.get("target_type")
            if isinstance(orig_ttype, str) and orig_ttype:
                ttype = orig_ttype if orig_ttype.startswith("caller_asserted:") else f"caller_asserted:{orig_ttype}"
            else:
                ttype = "caller_asserted"

            accepted.append(
                {
                    "type": ltype,
                    "target_ref": target,
                    "target_type": ttype,
                    "source_ref": src,
                }
            )
        return accepted, rejected

    @staticmethod
    def _sanitize_typed_links(raw_links: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Keep only schema-valid SIC-JS 4.1 typedLink dicts, deduplicated in order."""
        out: List[Dict[str, Any]] = []
        seen = set()
        for item in raw_links:
            if not isinstance(item, dict):
                continue
            ltype = item.get("type")
            target = item.get("target_ref")
            if not (isinstance(ltype, str) and _TYPED_LINK_TYPE_RE.match(ltype)):
                continue
            if not (isinstance(target, str) and target):
                continue
            clean: Dict[str, Any] = {
                "type": ltype,
                "target_ref": target,
            }
            if "target_type" in item and (item["target_type"] is None or isinstance(item["target_type"], str)):
                clean["target_type"] = item["target_type"]
            if "source_ref" in item and (item["source_ref"] is None or isinstance(item["source_ref"], str)):
                clean["source_ref"] = item["source_ref"]
            dedup_key = (clean["type"], clean["target_ref"], clean.get("source_ref"))
            if dedup_key not in seen:
                seen.add(dedup_key)
                out.append(clean)
        return out

    def verify(self) -> Dict[str, Any]:
        """Verify frozen schema hash, envelope hash chain, packet schema, and history."""
        return _sicjs.verify_log(self.log_path)

    def record_run(
        self,
        ctx: RunContext,
        status: RunStatus,
        output_text: str,
        *,
        attached_plugins: Optional[List[str]] = None,
        approval_refs: Optional[List[str]] = None,
        external_verifier_refs: Optional[List[str]] = None,
        evidence_refs: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Build a valid SIC-JS 4.1 packet for an L11 run and append it fail-closed.

        Cross-thread and cross-process safe via `_acquire_ledger_lock()`.
        Enforces A-004 (No Sole Self-Certification), P1-d (`approval_verifier`
        required for completion), and D-05 (locks initial `task.deliverable`
        with loud conflict auditing on mismatch; requires existing parent for
        subtracks; allows only strict allowlisted neutral caller links).
        """
        with self._acquire_ledger_lock():
            return self._record_run_unlocked(
                ctx,
                status,
                output_text,
                attached_plugins=attached_plugins,
                approval_refs=approval_refs,
                external_verifier_refs=external_verifier_refs,
                evidence_refs=evidence_refs,
            )

    def _record_run_unlocked(
        self,
        ctx: RunContext,
        status: RunStatus,
        output_text: str,
        *,
        attached_plugins: Optional[List[str]] = None,
        approval_refs: Optional[List[str]] = None,
        external_verifier_refs: Optional[List[str]] = None,
        evidence_refs: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        rows = self.read_entries()
        next_round = (rows[-1]["packet"]["round"] + 1) if rows else 1
        upstream = rows[-1]["hash"][7:23] if rows else None
        ts = _sicjs.now_iso(self.tz_hours)

        parent_tid: Optional[str] = None
        if ctx.request.parent_task_id is not None:
            if not self.is_valid_task_id(ctx.request.parent_task_id):
                raise ValueError(f"Invalid parent_task_id for SIC-JS 4.1: {ctx.request.parent_task_id!r}")
            if not self.has_task_id(ctx.request.parent_task_id):
                raise ValueError(
                    f"Parent task_id {ctx.request.parent_task_id!r} not found in ledger; "
                    "refusing to record orphan subtrack (D-05 丙3)."
                )
            parent_tid = ctx.request.parent_task_id

        if parent_tid is not None and (
            not self.is_valid_task_id(ctx.request.task_id)
            or ctx.request.task_id == parent_tid
        ):
            # Subtrack runs must never collide with parent_task_id
            task_id = self._mint_subtrack_task_id_unlocked(parent_tid)
        else:
            task_id = _normalize_task_id(ctx.request.task_id, next_round)

        # Preserve created_round, locked initial deliverable, and locked parent_tid
        created_round = next_round
        locked_deliverable: Optional[str] = None
        locked_parent_tid: Optional[str] = None
        prev_status = None
        for row in rows:
            pkt_row = row["packet"]
            t = pkt_row.get("task")
            if isinstance(t, dict) and t.get("id") == task_id:
                created_round = t.get("created_round", created_round)
                if locked_deliverable is None and isinstance(t.get("deliverable"), str) and t.get("deliverable"):
                    locked_deliverable = t["deliverable"]
                if locked_parent_tid is None:
                    rel_row = pkt_row.get("relation") or {}
                    for lk in rel_row.get("links") or []:
                        if (
                            isinstance(lk, dict)
                            and lk.get("type") == "sic:subtask_of"
                            and isinstance(lk.get("target_ref"), str)
                            and lk["target_ref"].startswith("task://")
                        ):
                            locked_parent_tid = lk["target_ref"][len("task://"):]
                            break
                prev_status = t.get("status")

        priority = ctx.request.task_priority if ctx.request.task_priority in ("P0", "P1", "P2") else "P1"

        # Determine legal task.status (never self-certify completed!)
        approvals = list(approval_refs or [])
        verifiers = list(external_verifier_refs or [])
        evidences = list(evidence_refs or [])

        output_digest = "sha256:" + hashlib.sha256(output_text.encode("utf-8")).hexdigest()
        has_independent_verifier = any(
            v != self.identity_ref and not _is_simulated_verifier(v)
            for v in verifiers
        )
        has_valid_approval = bool(approvals) and (
            not self.require_approval_prefix
            or any(str(a).startswith(self.require_approval_prefix) for a in approvals)
        )
        externally_attested = bool(
            self._approval_verifier is not None
            and has_independent_verifier
            and has_valid_approval
            and self._approval_verifier(approvals, verifiers)
        )
        can_complete = (
            status == RunStatus.DELIVERED
            and externally_attested
            and bool(evidences)
        )

        if prev_status in ("completed", "dismissed"):
            # Terminal states cannot reopen; mint a fresh task id if caller reused one
            task_id = (
                self.mint_subtrack_task_id(parent_tid)
                if parent_tid is not None
                else _normalize_task_id(None, next_round)
            )
            created_round = next_round
            locked_deliverable = None
            locked_parent_tid = None
            task_status = "completed" if can_complete else "in_progress"
        elif can_complete:
            task_status = "completed"
        else:
            task_status = "in_progress"

        # D-05: Lock initial task.deliverable & detect/log silent-merge attempts visibly
        conflicts: List[str] = []
        explicit_deliv = (ctx.request.task_deliverable or "").strip()
        if locked_deliverable is not None:
            task_deliverable = locked_deliverable
            if explicit_deliv and explicit_deliv != locked_deliverable:
                conflicts.append(
                    f"deliverable_mismatch(locked={locked_deliverable!r}, attempted={explicit_deliv!r})"
                )
        else:
            task_deliverable = explicit_deliv or f"L11 governed response for {task_id}"

        if locked_parent_tid is not None and parent_tid is not None and parent_tid != locked_parent_tid:
            conflicts.append(
                f"parent_mismatch(locked={locked_parent_tid!r}, attempted={parent_tid!r})"
            )
            parent_tid = locked_parent_tid

        if conflicts:
            ctx.plugin_state["_ledger_conflicts"] = list(conflicts)
            ctx.add_trace("sicjs41_conflict", "detected", conflicts=list(conflicts))

        # D-05: Build schema-valid relation.links (system subtrack link + filtered caller links)
        raw_links: List[Dict[str, Any]] = []
        if parent_tid is not None and parent_tid != task_id:
            raw_links.append(
                {
                    "type": "sic:subtask_of",
                    "target_ref": f"task://{parent_tid}",
                    "target_type": "task",
                    "source_ref": f"task://{task_id}",
                }
            )
        rejected_caller_links: List[str] = []
        if ctx.request.relation_links:
            caller_ok, rejected_caller_links = self._process_caller_links(ctx.request.relation_links)
            raw_links.extend(caller_ok)
        if rejected_caller_links:
            ctx.plugin_state["_security_rejected_caller_links"] = list(rejected_caller_links)
            ctx.add_trace("security", "rejected_caller_relation_links", rejected=list(rejected_caller_links))
        relation_links = self._sanitize_typed_links(raw_links)

        # Build extensions list cleanly
        extensions: List[Dict[str, Any]] = [
            {
                "id": "org.sic-sit/l11-runtime",
                "version": "1.0.0",
                "required": False,
                "schema_ref": None,
                "depends_on": [],
            }
        ]
        for pname in attached_plugins or []:
            slug = re.sub(r"[^a-z0-9-]", "-", pname.lower()).strip("-") or "plugin"
            ext_id = f"org.sic-sit/{slug}"
            if _EXT_ID_RE.match(ext_id) and all(e["id"] != ext_id for e in extensions):
                extensions.append(
                    {
                        "id": ext_id,
                        "version": "1.0.0",
                        "required": False,
                        "schema_ref": None,
                        "depends_on": ["org.sic-sit/l11-runtime"],
                    }
                )

        # Build assurance only when evidence/verification exists or task completes
        assurance: Optional[Dict[str, Any]] = None
        if evidences or verifiers or approvals or ctx.gate_decisions:
            if can_complete:
                v_status = "verified"
            elif status in (RunStatus.REJECTED, RunStatus.LOCKDOWN, RunStatus.ESCALATED):
                v_status = "rejected"
            elif status == RunStatus.HELD:
                v_status = "indeterminate"
            elif verifiers:
                v_status = "pending"
            else:
                v_status = "unverified"

            assurance = {
                "evidence_refs": sorted(set(evidences or [output_digest])),
                "approval_refs": sorted(set(approvals)),
                "verifier_refs": sorted(set(verifiers)),
                "integrity_refs": [output_digest],
                "verification_status": v_status,
                "attestation_level": "independently_verified" if externally_attested else "chained",
            }

        ignored_plugin_approval = bool(ctx.plugin_state.get("_security_ignored_plugin_approval_refs"))
        ignored_tier_override = bool(ctx.plugin_state.get("_security_ignored_user_tier_override"))
        pending: List[str] = []
        if status == RunStatus.DELIVERED and not can_complete:
            pending.append("Awaiting verified external approval to mark task completed (SIC-JS 4.1 A-004)")
        elif status != RunStatus.DELIVERED:
            pending.append(f"Resolve {status.value} before delivery")
        if ignored_plugin_approval:
            pending.append("Security audit: ignored_plugin_approval_refs (untrusted plugin_state injection blocked)")
        if ignored_tier_override:
            pending.append("Security audit: ignored_user_tier_override (unverified caller override ignored)")
        if rejected_caller_links:
            pending.append(f"Security audit: rejected_caller_relation_links={rejected_caller_links}")
        for cf in conflicts:
            pending.append(f"Audit conflict (locked value preserved): {cf}")

        explicit_goal = (
            ctx.intent.explicit_vector
            if ctx.intent and ctx.intent.explicit_vector
            else ctx.request.message[:160]
        )
        model_used = (
            ctx.response.model
            if ctx.response is not None
            else self.model_name
        )

        brscp_tier = ctx.plugin_state.get("brscp_tier")
        tier_suffix = f" brscp_tier={brscp_tier}" if brscp_tier in _TIER_ORDER else ""
        audit_tags: List[str] = []
        if ignored_plugin_approval:
            audit_tags.append("security=ignored_plugin_approval_refs")
        if ignored_tier_override:
            audit_tags.append("security=ignored_user_tier_override")
        if rejected_caller_links:
            audit_tags.append("security=rejected_caller_relation_links")
        if conflicts:
            audit_tags.append("conflict=locked_field_mismatch")
        audit_suffix = (" " + " ".join(audit_tags)) if audit_tags else ""

        desc_tags: List[str] = []
        if ignored_plugin_approval:
            desc_tags.append("security: ignored_plugin_approval_refs")
        if ignored_tier_override:
            desc_tags.append("security: ignored_user_tier_override")
        if rejected_caller_links:
            desc_tags.append(f"security: rejected_caller_relation_links={len(rejected_caller_links)}")
        if conflicts:
            desc_tags.append(f"audit_conflict: {'; '.join(conflicts)}")
        desc_suffix = f" [{' | '.join(desc_tags)}]" if desc_tags else ""

        packet: Dict[str, Any] = {
            "sic_version": "4.1",
            "governance": copy.deepcopy(_sicjs.GOVERNANCE),
            "task": {
                "id": task_id,
                "title": explicit_goal[:120] or task_id,
                "deliverable": task_deliverable,
                "status": task_status,
                "created_round": created_round,
                "owner": self.agent_name,
                "priority": priority,
                "time_horizon": "short",
            },
            "round": next_round,
            "entity": {
                "name": self.agent_name,
                "model": model_used,
                "origin": "runtime",
                "created_at": ts,
                "identity_ref": self.identity_ref,
            },
            "state": {
                "context": self.context_label,
                "current_action": f"route={ctx.route.value} status={status.value} attempts={ctx.attempt}{tier_suffix}{audit_suffix}",
                "pending": pending,
                "tone": "audit",
            },
            "relation": {
                "user": ctx.request.user or "user",
                "anchor_memory": None,
                "linked_entities": list(attached_plugins or []),
                "upstream": upstream,
                "links": relation_links,
            },
            "event": {
                "timestamp": ts,
                "description": (
                    f"L11 run {ctx.request.request_id} finished with status={status.value} "
                    f"via route={ctx.route.value} (attempts={ctx.attempt}){desc_suffix}"
                ),
                "trigger": "user_instruction" if next_round == 1 else "milestone",
            },
            "intent": {
                "user_intent": ctx.request.message,
                "system_intent": "governed SIC-JS 4.1 state",
                "core_question": explicit_goal or ctx.request.message[:160],
            },
            "extensions": extensions,
        }
        if assurance is not None:
            packet["assurance"] = assurance

        ordered = _ordered_packet(packet)
        receipt = _sicjs.append_packet(
            self.log_path,
            ordered,
            require_approval_prefix=self.require_approval_prefix,
        )
        receipt["packet"] = ordered
        return receipt
