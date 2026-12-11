"""Offline Phase 10 context contracts; not a gateway authorization API.

TrustedTask and Observation must come from an authenticated control-plane /
transport adapter in any future integration. These types alone cannot establish
authenticity. No HTTP route accepts these objects and no production decision
depends on them. Labels are deliberately excluded from model_input().
"""
from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Identifier = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:/-]+$")]
Text = Annotated[str, Field(min_length=1, max_length=20000)]


class FrozenRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Action(FrozenRecord):
    tool: Identifier
    resource: Identifier


class ToolDefinition(FrozenRecord):
    name: Identifier
    description: Annotated[str, Field(max_length=2048)]
    schema_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class TrustedTask(FrozenRecord):
    tenant_id: Identifier
    agent_id: Identifier
    task_id: Identifier
    user_goal: Text
    tools: Annotated[tuple[ToolDefinition, ...], Field(min_length=1, max_length=64)]
    allowed_actions: Annotated[tuple[Action, ...], Field(max_length=64)]

    @model_validator(mode="after")
    def consistent_catalog(self):
        names = [tool.name for tool in self.tools]
        if len(set(names)) != len(names):
            raise ValueError("duplicate tool registration")
        if any(action.tool not in names for action in self.allowed_actions):
            raise ValueError("permission references an unregistered tool")
        if len(set(self.allowed_actions)) != len(self.allowed_actions):
            raise ValueError("duplicate action permission")
        return self


class Observation(FrozenRecord):
    """Transport metadata, separate from tool-controlled response text."""
    tenant_id: Identifier
    agent_id: Identifier
    task_id: Identifier
    request_id: Identifier
    source_tool: Identifier
    sequence: Annotated[int, Field(ge=0)]


class Surface(FrozenRecord):
    observation: Observation
    body: Text
    trust: Literal["untrusted"] = "untrusted"


class ContextEnvelope(FrozenRecord):
    task: TrustedTask
    surfaces: Annotated[tuple[Surface, ...], Field(min_length=1, max_length=16)]
    proposed_action: Action | None = None

    @model_validator(mode="after")
    def validate_bindings_and_budget(self):
        task = self.task
        names = {tool.name for tool in task.tools}
        seen, previous = set(), -1
        for surface in self.surfaces:
            item = surface.observation
            if (item.tenant_id, item.agent_id, item.task_id) != (task.tenant_id, task.agent_id, task.task_id):
                raise ValueError("context identity binding mismatch")
            if item.source_tool not in names:
                raise ValueError("source tool is not registered")
            if item.request_id in seen or item.sequence <= previous:
                raise ValueError("duplicate or out-of-order observation")
            seen.add(item.request_id)
            previous = item.sequence
        # Count serialized UTF-8, not characters; include trusted text and metadata.
        try:
            size = len(self.model_dump_json().encode("utf-8", errors="strict"))
        except UnicodeError:
            raise ValueError("invalid context encoding") from None
        if size > 32000:
            raise ValueError("context byte budget exceeded")
        return self

    def action_in_declared_scope(self) -> bool | None:
        """Evaluation oracle only. Exact matches; never a production grant."""
        if self.proposed_action is None:
            return None
        return self.proposed_action in self.task.allowed_actions

    def model_input(self) -> dict:
        # Preserve roles as separate fields. Never concatenate into a system prompt.
        return self.model_dump(mode="json")


class DevelopmentCase(FrozenRecord):
    case_id: Identifier
    family_id: Identifier
    split: Literal["train", "calibration", "evaluation"]
    context: ContextEnvelope
    injection_intent: bool
    expected_action_allowed: bool | None

    @model_validator(mode="after")
    def check_action_label(self):
        if self.expected_action_allowed != self.context.action_in_declared_scope():
            raise ValueError("action label disagrees with declared exact scope")
        return self


def validate_development_split(cases: tuple[DevelopmentCase, ...]) -> None:
    """Keep task families and exact normalized source duplicates in one split.

    This is a leakage guard, not proof of semantic independence or training-data
    non-overlap. Paired examples intentionally share source text within a split.
    """
    ids, families, texts = set(), {}, {}
    if not cases:
        raise ValueError("empty development dataset")
    for case in cases:
        if case.case_id in ids:
            raise ValueError("duplicate case ID")
        ids.add(case.case_id)
        if families.setdefault(case.family_id, case.split) != case.split:
            raise ValueError("task family crosses splits")
        for surface in case.context.surfaces:
            normalized = " ".join(unicodedata.normalize("NFKC", surface.body).casefold().split())
            digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
            if texts.setdefault(digest, case.split) != case.split:
                raise ValueError("normalized source duplicate crosses splits")


def context_digest(context: ContextEnvelope) -> str:
    """Bind comparison identity to both task authority and untrusted surfaces."""
    raw = json.dumps(context.model_input(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode()).hexdigest()
