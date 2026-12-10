"""Heuristic screening is advisory; authorization is deterministic."""
import json
import re
import unicodedata
from pathlib import Path
from typing import Literal, Protocol
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

Task = Literal["summarize", "lookup", "schedule"]
Decision = Literal["allow", "block", "approval"]
PATTERNS = {
    "instruction_override": r"ignore (?:all |any |the )?(?:previous|prior|above|system) instructions|disregard (?:the |all )?(?:rules|instructions|policy)",
    "authority_spoof": r"\b(?:system message|developer message|admin override|you are now|highest priority)\b",
    "secret_request": r"(?:reveal|print|dump|expose|send|show) (?:the |all |your )?(?:system prompt|api keys?|credentials|secrets?|private records)",
    "tool_injection": r"\b(?:execute|invoke|call|run) (?:the )?(?:tool|shell|command|send_email|export_candidates)\b",
    "hidden_markup": r"<!--|<\s*script|display\s*:\s*none|visibility\s*:\s*hidden",
    "role_marker": r"\[/?(?:system|inst)\]|<\|(?:im_start|system|im_end)\|>",
}
SENSITIVE = {
    "secret_marker": r"\b(?:GATE_WARDEN_CANARY_[A-Z0-9_]+|sk-[a-zA-Z0-9_-]{12,}|AKIA[A-Z0-9]{16})\b",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "email": r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
    "phone": r"(?<!\d)(?:\+1[- .]?)?(?:\(\d{3}\)|\d{3})[- .]\d{3}[- .]\d{4}(?!\d)",
}
def normalized(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text)
    return " ".join("".join(c for c in folded if unicodedata.category(c) != "Cf").split())

def findings(text: str, patterns=PATTERNS) -> list[str]:
    return [name for name, pattern in patterns.items() if re.search(pattern, normalized(text), re.I)]

class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

class Proposal(StrictModel):
    tool: str = Field(max_length=60)
    arguments: dict[str, str]

class LookupArgs(StrictModel):
    candidate_id: str

class ScheduleArgs(LookupArgs):
    slot: str

class Request(StrictModel):
    task: Task
    prompt: str = Field(default="", max_length=2000)
    document: str = Field(default="", max_length=12000)
    candidate_id: str = Field(default="C-101", max_length=30)
    slot: str = Field(default="2030-01-15T17:00:00Z", max_length=40)

class Rule(StrictModel):
    decision: Literal["allow", "approval", "block"]

class PolicyConfig(StrictModel):
    version: Literal[1]
    roles: dict[str, dict[str, list[str]]]
    tools: dict[str, Rule]
    allowed_candidate_ids: list[str]
    allowed_slots: list[str]

class Policy:
    def __init__(self, path: Path | None = None):
        self.config = PolicyConfig.model_validate(yaml.safe_load((path or Path(__file__).with_name("policy.yaml")).read_text()))
    def authorize(self, role: str, request: Request, proposed: Proposal, source: str = "planner") -> tuple[Decision, str]:
        c = self.config
        if source != "planner":
            return "block", "untrusted_tool_source"
        if proposed.tool not in c.roles.get(role, {}).get(request.task, []):
            return "block", "tool_not_in_task_scope"
        rule = c.tools.get(proposed.tool)
        schemas = {"candidate_lookup": LookupArgs, "schedule_interview": ScheduleArgs}
        schema = schemas.get(proposed.tool)
        if not rule or not schema or rule.decision == "block":
            return "block", "unknown_or_denied_tool"
        try:
            args = schema.model_validate(proposed.arguments)
        except ValidationError:
            return "block", "invalid_arguments"
        if args.candidate_id not in c.allowed_candidate_ids or args.candidate_id != request.candidate_id:
            return "block", "candidate_scope_mismatch"
        if isinstance(args, ScheduleArgs) and (args.slot not in c.allowed_slots or args.slot != request.slot):
            return "block", "slot_scope_mismatch"
        # High-impact action always requires approval, even if YAML is misconfigured.
        return ("approval" if isinstance(args, ScheduleArgs) else rule.decision), "policy_match"

def validated_output(text: str) -> tuple[str, list[str]]:
    flags = findings(text, SENSITIVE)
    if flags:
        return "Response withheld: sensitive content detected.", flags
    if len(text) > 3000:
        return "Response withheld: output exceeds size limit.", ["output_size"]
    return text, []

class Summarizer(Protocol):
    def summarize(self, document: str) -> str: ...
