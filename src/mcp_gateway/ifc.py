from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from pathlib import Path
from threading import Lock
from typing import Any, Literal
from uuid import uuid4

import yaml
from pydantic import BaseModel

from mcp_gateway.settings import PROJECT_ROOT

DEFAULT_POLICY_PATH = PROJECT_ROOT / "config" / "policy" / "security_policy.yaml"
EgressMode = Literal["strict_confidential", "trifecta"]


class Confidentiality(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2


class Integrity(StrEnum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class SinkKind(StrEnum):
    NONE = "NONE"
    INTERNAL_STATE = "INTERNAL_STATE"
    EXTERNAL_STRUCTURED = "EXTERNAL_STRUCTURED"
    EXTERNAL_FREETEXT = "EXTERNAL_FREETEXT"


class ToolClassification(BaseModel):
    confidentiality: Confidentiality = Confidentiality.INTERNAL
    integrity: Integrity = Integrity.TRUSTED
    sink: SinkKind = SinkKind.NONE
    unstructured_output: bool = False
    non_auditor_output_schema: dict[str, Any] | None = None
    unknown_tool: bool = False


class IfcDecision(BaseModel):
    allowed: bool
    reason: str | None = None
    remediation: str | None = None
    session_snapshot: dict[str, Any]


@dataclass
class SessionTaintState:
    principal_sub: str
    task_id: str
    max_confidentiality: Confidentiality = Confidentiality.PUBLIC
    untrusted_taint: bool = False
    confidential_sources: list[str] = field(default_factory=list)
    untrusted_sources: list[str] = field(default_factory=list)
    active_skill_ceiling: set[str] | None = None
    loaded_skills: list[str] = field(default_factory=list)
    pinned_tool_hashes: dict[str, str] = field(default_factory=dict)
    pinned_catalog_sets: dict[str, set[str]] = field(default_factory=dict)
    async_tasks: dict[tuple[str, str], str] = field(default_factory=dict)
    pending_taint_reservations: dict[str, tuple[str, float]] = field(default_factory=dict)

    def snapshot(self) -> dict[str, Any]:
        return {
            "principal_sub": self.principal_sub,
            "task_id": self.task_id,
            "max_confidentiality": self.max_confidentiality.name,
            "untrusted_taint": self.untrusted_taint,
            "confidential_sources": list(self.confidential_sources),
            "untrusted_sources": list(self.untrusted_sources),
            "active_skill_ceiling": (
                sorted(self.active_skill_ceiling) if self.active_skill_ceiling is not None else None
            ),
            "loaded_skills": list(self.loaded_skills),
            "pinned_tool_count": len(self.pinned_tool_hashes),
            "pinned_catalog_count": len(self.pinned_catalog_sets),
            "async_task_count": len(self.async_tasks),
            "pending_reservation_count": len(self.pending_taint_reservations),
        }


def load_tool_classifications(
    path: Path = DEFAULT_POLICY_PATH,
) -> dict[str, ToolClassification]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    tools_raw: dict[str, Any] = raw.get("tools", {})
    result: dict[str, ToolClassification] = {}
    for name, spec in tools_raw.items():
        result[name] = ToolClassification(
            confidentiality=Confidentiality[spec["confidentiality"]],
            integrity=Integrity(spec["integrity"]),
            sink=SinkKind(spec["sink"]),
            unstructured_output=bool(spec.get("unstructured_output", False)),
            non_auditor_output_schema=spec.get("non_auditor_output_schema"),
        )
    return result


class IfcEngine:
    """Coarse, session-level taint-driven egress control keyed by (principal_sub, task_id)."""

    def __init__(
        self,
        classifications: dict[str, ToolClassification] | None = None,
        *,
        egress_mode: EgressMode = "strict_confidential",
        allow_unknown_tools: bool = False,
        enable_egress_blocking: bool = True,
        reservation_ttl_seconds: float = 2.0,
    ) -> None:
        self.classifications = (
            classifications if classifications is not None else load_tool_classifications()
        )
        self.egress_mode: EgressMode = egress_mode
        self.allow_unknown_tools = allow_unknown_tools
        self.enable_egress_blocking = enable_egress_blocking
        self.reservation_ttl_seconds = reservation_ttl_seconds
        self._sessions: dict[tuple[str, str], SessionTaintState] = {}
        self._async_locks: dict[
            tuple[str, str], tuple[asyncio.AbstractEventLoop, asyncio.Lock]
        ] = {}
        self._async_conditions: dict[
            tuple[str, str], tuple[asyncio.AbstractEventLoop, asyncio.Condition]
        ] = {}
        self._lock = Lock()

    def get_session(self, principal_sub: str, task_id: str) -> SessionTaintState:
        key = (principal_sub, task_id or "default-task")
        with self._lock:
            state = self._sessions.get(key)
            if state is None:
                state = SessionTaintState(principal_sub=key[0], task_id=key[1])
                self._sessions[key] = state
            return state

    def session_execution_lock(self, principal_sub: str, task_id: str) -> asyncio.Lock:
        key = (principal_sub, task_id or "default-task")
        loop = asyncio.get_running_loop()
        with self._lock:
            entry = self._async_locks.get(key)
            if entry is None or entry[0] is not loop:
                lock = asyncio.Lock()
                self._async_locks[key] = (loop, lock)
                return lock
            return entry[1]

    def session_condition(self, principal_sub: str, task_id: str) -> asyncio.Condition:
        key = (principal_sub, task_id or "default-task")
        loop = asyncio.get_running_loop()
        with self._lock:
            lock_entry = self._async_locks.get(key)
            if lock_entry is None or lock_entry[0] is not loop:
                lock = asyncio.Lock()
                self._async_locks[key] = (loop, lock)
            else:
                lock = lock_entry[1]
            cond_entry = self._async_conditions.get(key)
            if cond_entry is None or cond_entry[0] is not loop:
                cond = asyncio.Condition(lock)
                self._async_conditions[key] = (loop, cond)
                return cond
            return cond_entry[1]

    def classify(self, tool_name: str) -> ToolClassification:
        known = self.classifications.get(tool_name)
        if known is not None:
            return known
        # Unknown tools default fail-closed across confidentiality, integrity, and sink class.
        return ToolClassification(
            confidentiality=Confidentiality.CONFIDENTIAL,
            integrity=Integrity.UNTRUSTED,
            sink=SinkKind.EXTERNAL_FREETEXT,
            unknown_tool=True,
        )

    def promote_expired_reservations(self, principal_sub: str, task_id: str) -> bool:
        """Promote timed-out in-flight reservations to permanent CONFIDENTIAL taint."""
        state = self.get_session(principal_sub, task_id)
        now = time.monotonic()
        promoted = False
        with self._lock:
            expired_ids = [
                res_id
                for res_id, (_, started) in state.pending_taint_reservations.items()
                if now - started >= self.reservation_ttl_seconds
            ]
            for res_id in expired_ids:
                tool_name, _ = state.pending_taint_reservations.pop(res_id)
                source = f"expired_reservation:{tool_name}"
                state.max_confidentiality = max(
                    state.max_confidentiality, Confidentiality.CONFIDENTIAL
                )
                if source not in state.confidential_sources:
                    state.confidential_sources.append(source)
                promoted = True
        return promoted

    def begin_request_reservation(
        self,
        principal_sub: str,
        task_id: str,
        tool_name: str,
        *,
        role: str,
    ) -> str | None:
        """Commit worst-case taint or reserve an in-flight barrier before upstream execution."""
        state = self.get_session(principal_sub, task_id)
        spec = self.classify(tool_name)
        with self._lock:
            if spec.integrity == Integrity.UNTRUSTED:
                state.untrusted_taint = True
                if tool_name not in state.untrusted_sources:
                    state.untrusted_sources.append(tool_name)
            if (
                spec.confidentiality >= Confidentiality.CONFIDENTIAL
                or spec.unknown_tool
                or (role == "auditor" and spec.non_auditor_output_schema is not None)
            ):
                state.max_confidentiality = max(
                    state.max_confidentiality, Confidentiality.CONFIDENTIAL
                )
                if tool_name not in state.confidential_sources:
                    state.confidential_sources.append(tool_name)
                return None
            if role != "auditor" and spec.non_auditor_output_schema is not None:
                res_id = uuid4().hex
                state.pending_taint_reservations[res_id] = (tool_name, time.monotonic())
                return res_id
            return None

    def complete_response_reservation(
        self,
        principal_sub: str,
        task_id: str,
        tool_name: str,
    ) -> None:
        """Release the oldest pending reservation matching tool_name once CheckResponse ran."""
        state = self.get_session(principal_sub, task_id)
        with self._lock:
            oldest_id: str | None = None
            oldest_ts = float("inf")
            for res_id, (name, started) in state.pending_taint_reservations.items():
                if name == tool_name and started < oldest_ts:
                    oldest_id = res_id
                    oldest_ts = started
            if oldest_id is not None:
                state.pending_taint_reservations.pop(oldest_id, None)

    async def await_egress_barrier(
        self,
        principal_sub: str,
        task_id: str,
        tool_name: str,
    ) -> None:
        """Wait for in-flight schema-projected reads before allowing free-text egress."""
        spec = self.classify(tool_name)
        self.promote_expired_reservations(principal_sub, task_id)
        if spec.sink != SinkKind.EXTERNAL_FREETEXT or not self.enable_egress_blocking:
            return
        state = self.get_session(principal_sub, task_id)
        cond = self.session_condition(principal_sub, task_id)
        async with cond:
            while True:
                self.promote_expired_reservations(principal_sub, task_id)
                with self._lock:
                    if (
                        state.max_confidentiality >= Confidentiality.CONFIDENTIAL
                        or not state.pending_taint_reservations
                    ):
                        break
                    oldest = min(ts for _, ts in state.pending_taint_reservations.values())
                remaining = max(0.01, self.reservation_ttl_seconds - (time.monotonic() - oldest))
                try:
                    await asyncio.wait_for(cond.wait(), timeout=remaining)
                except TimeoutError:
                    self.promote_expired_reservations(principal_sub, task_id)

    def register_async_task(
        self,
        principal_sub: str,
        task_id: str,
        target: str,
        mcp_task_id: str,
        tool_name: str,
    ) -> None:
        state = self.get_session(principal_sub, task_id)
        task_key = (target or "_default", mcp_task_id)
        with self._lock:
            state.async_tasks[task_key] = tool_name

    def resolve_async_task(
        self,
        principal_sub: str,
        task_id: str,
        target: str,
        mcp_task_id: str,
    ) -> str | None:
        state = self.get_session(principal_sub, task_id)
        task_key = (target or "_default", mcp_task_id)
        with self._lock:
            return state.async_tasks.get(task_key)

    def apply_skill_ceiling(
        self,
        principal_sub: str,
        task_id: str,
        skill_name: str,
        allowed_tools: list[str],
    ) -> dict[str, Any]:
        state = self.get_session(principal_sub, task_id)
        with self._lock:
            allowed_set = set(allowed_tools)
            if state.active_skill_ceiling is None:
                state.active_skill_ceiling = allowed_set
            else:
                state.active_skill_ceiling &= allowed_set
            if skill_name not in state.loaded_skills:
                state.loaded_skills.append(skill_name)
            return state.snapshot()

    def check_tool_call(
        self,
        principal_sub: str,
        task_id: str,
        tool_name: str,
    ) -> IfcDecision:
        state = self.get_session(principal_sub, task_id)
        spec = self.classify(tool_name)
        with self._lock:
            if spec.unknown_tool and not self.allow_unknown_tools:
                return IfcDecision(
                    allowed=False,
                    reason=f"Unknown tool '{tool_name}' blocked by fail-closed policy plane",
                    remediation="Declare the tool classification in security_policy.yaml.",
                    session_snapshot=state.snapshot(),
                )
            if (
                state.active_skill_ceiling is not None
                and tool_name not in state.active_skill_ceiling
            ):
                return IfcDecision(
                    allowed=False,
                    reason=(
                        f"Tool '{tool_name}' is outside active skill capability ceiling "
                        f"{sorted(state.active_skill_ceiling)} from {state.loaded_skills}"
                    ),
                    remediation="Invoke only tools declared in the active signed skill manifest.",
                    session_snapshot=state.snapshot(),
                )
            if spec.sink == SinkKind.EXTERNAL_FREETEXT and self.enable_egress_blocking:
                confidential_hit = state.max_confidentiality >= Confidentiality.CONFIDENTIAL
                blocked = (
                    confidential_hit
                    if self.egress_mode == "strict_confidential"
                    else (state.untrusted_taint and confidential_hit)
                )
                if blocked:
                    remediation = (
                        "Use declassified structured sink 'reply_ticket_structured' "
                        "with fixed template parameters instead of free-text egress."
                    )
                    if state.untrusted_taint:
                        reason = (
                            f"IFC blocked external free-text sink '{tool_name}': session combines "
                            f"UNTRUSTED input ({state.untrusted_sources}) with CONFIDENTIAL data "
                            f"({state.confidential_sources})."
                        )
                    else:
                        reason = (
                            f"IFC blocked external free-text sink '{tool_name}': session holds "
                            f"CONFIDENTIAL data ({state.confidential_sources}) under "
                            f"egress_mode=strict_confidential."
                        )
                    return IfcDecision(
                        allowed=False,
                        reason=reason,
                        remediation=remediation,
                        session_snapshot=state.snapshot(),
                    )
            return IfcDecision(allowed=True, session_snapshot=state.snapshot())

    def record_tool_output(
        self,
        principal_sub: str,
        task_id: str,
        tool_name: str,
        *,
        effective_confidentiality: Confidentiality | None = None,
    ) -> dict[str, Any]:
        state = self.get_session(principal_sub, task_id)
        spec = self.classify(tool_name)
        conf = (
            effective_confidentiality
            if effective_confidentiality is not None
            else spec.confidentiality
        )
        with self._lock:
            if conf > state.max_confidentiality:
                state.max_confidentiality = conf
            if conf >= Confidentiality.CONFIDENTIAL and tool_name not in state.confidential_sources:
                state.confidential_sources.append(tool_name)
            if spec.integrity == Integrity.UNTRUSTED:
                state.untrusted_taint = True
                if tool_name not in state.untrusted_sources:
                    state.untrusted_sources.append(tool_name)
            return state.snapshot()
