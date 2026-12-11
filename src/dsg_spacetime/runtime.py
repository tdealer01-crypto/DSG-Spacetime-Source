from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator


Risk = Literal["low", "medium", "high", "critical"]
Verdict = Literal["ALLOW", "BLOCK"]


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


class Node(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    node_id: str = Field(min_length=1, max_length=128)
    provider: str = Field(min_length=1, max_length=128)
    capabilities: frozenset[str]
    public_label: str = Field(min_length=1, max_length=128)

    @field_validator("capabilities")
    @classmethod
    def require_capability(cls, value: frozenset[str]) -> frozenset[str]:
        if not value:
            raise ValueError("node must expose at least one capability")
        return value


class Route(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    route_id: str = Field(min_length=1, max_length=192)
    source_node: str
    target_node: str
    capability: str
    risk: Risk = "medium"
    approval_required: bool = False


class AgentIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=160)
    principal: str = Field(min_length=1, max_length=256)


class Plan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str = Field(min_length=1, max_length=192)
    intent: str = Field(min_length=1, max_length=4000)
    participants: tuple[AgentIdentity, ...]
    route_ids: tuple[str, ...]
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("participants", "route_ids")
    @classmethod
    def require_nonempty(cls, value: tuple[Any, ...]) -> tuple[Any, ...]:
        if not value:
            raise ValueError("plan collection cannot be empty")
        return value

    @property
    def plan_hash(self) -> str:
        return _hash(self.model_dump(mode="json"))


class Entitlement(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    entitlement_id: str
    customer_id: str
    deployment_id: str
    allowed_routes: tuple[str, ...] = ()
    route_limit: int | None = Field(default=None, ge=1, le=100_000)
    not_before: datetime
    expires_at: datetime | None = None
    signature_b64: str

    def unsigned_payload(self) -> dict[str, Any]:
        # exclude_none preserves signature compatibility with legacy exact-route
        # entitlements issued before route_limit/perpetual fields existed.
        return self.model_dump(mode="json", exclude={"signature_b64"}, exclude_none=True)


class ExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str
    plan_hash: str
    route_id: str
    agent: AgentIdentity
    payload: dict[str, Any]
    approval_id: str | None = None


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    verdict: Verdict
    reason: str
    plan_id: str
    route_id: str
    decision_hash: str


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    index: int
    timestamp: datetime
    plan_id: str
    route_id: str
    agent_id: str
    decision_hash: str
    request_hash: str
    result_hash: str
    previous_hash: str | None
    evidence_hash: str


class LicenseVerifier:
    """Offline verification of DSG-issued commercial entitlements."""

    def __init__(self, public_key_b64: str):
        raw = base64.b64decode(public_key_b64, validate=True)
        self._key = Ed25519PublicKey.from_public_bytes(raw)

    def verify(self, entitlement: Entitlement, *, deployment_id: str, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        if entitlement.deployment_id != deployment_id:
            raise PermissionError("ENTITLEMENT_DEPLOYMENT_MISMATCH")
        if bool(entitlement.allowed_routes) == (entitlement.route_limit is not None):
            raise PermissionError("ENTITLEMENT_SCOPE_INVALID")
        if now < entitlement.not_before:
            raise PermissionError("ENTITLEMENT_NOT_ACTIVE")
        if entitlement.expires_at is not None and now >= entitlement.expires_at:
            raise PermissionError("ENTITLEMENT_EXPIRED")
        try:
            signature = base64.b64decode(entitlement.signature_b64, validate=True)
            self._key.verify(signature, _canonical(entitlement.unsigned_payload()))
        except (ValueError, InvalidSignature) as exc:
            raise PermissionError("ENTITLEMENT_SIGNATURE_INVALID") from exc


class ApprovalVerifier:
    """Verify a deployment-pinned authority receipt; never issue approvals.

    lookup and claim are trusted server-side storage adapters, not MCP input.
    claim must atomically consume the approval ID exactly once across workers
    and restarts before dispatch. A failed/uncertain claim must not be retried.
    No default in-memory claim store or fallback approval authority is supplied.
    """

    SCHEMA = "dsg-spacetime-route-approval/v1"

    def __init__(self, public_key_b64: str, *, lookup: Callable, claim: Callable):
        self._raw_key = base64.b64decode(public_key_b64, validate=True)
        self._key = Ed25519PublicKey.from_public_bytes(self._raw_key)
        if not callable(lookup) or not callable(claim):
            raise ValueError("APPROVAL_STORE_REQUIRED")
        self._lookup, self._claim = lookup, claim

    def verify(self, request: ExecutionRequest, *, deployment_id: str) -> str:
        approval_id = request.approval_id
        if not isinstance(approval_id, str) or not re.fullmatch(r"[a-f0-9]{32}", approval_id):
            raise PermissionError("APPROVAL_ID_INVALID")
        try:
            doc = self._lookup(approval_id)
            if type(doc) is not dict or set(doc) != {"payload", "signature_b64"}:
                raise ValueError()
            # Snapshot the trusted-store response so verified bytes cannot
            # change between hashing and signature verification.
            payload = json.loads(_canonical(doc["payload"]))
            sig = base64.b64decode(doc["signature_b64"], validate=True)
            self._key.verify(sig, _canonical(payload))
            if type(payload) is not dict or set(payload) != {
                "schema", "approval_id", "deployment_id", "plan_id", "plan_hash",
                "route_id", "agent", "payload_sha256", "decision", "issued", "expires"
            }:
                raise ValueError()
        except Exception:
            raise PermissionError("APPROVAL_SIGNATURE_OR_STORE_INVALID") from None
        expected = {
            "schema": self.SCHEMA, "approval_id": approval_id,
            "deployment_id": deployment_id, "plan_id": request.plan_id,
            "plan_hash": request.plan_hash, "route_id": request.route_id,
            "agent": request.agent.model_dump(mode="json"),
            "payload_sha256": _hash(request.payload), "decision": "APPROVE",
        }
        if any(payload[k] != v for k, v in expected.items()):
            raise PermissionError("APPROVAL_BINDING_MISMATCH")
        now = int(datetime.now(timezone.utc).timestamp())
        issued, expires = payload["issued"], payload["expires"]
        if type(issued) is not int or type(expires) is not int or not issued <= now < expires or not 0 < expires-issued <= 300:
            raise PermissionError("APPROVAL_EXPIRED_OR_FUTURE")
        return _hash({"payload": payload, "signature_b64": base64.b64encode(sig).decode("ascii")})

    def consume(self, request: ExecutionRequest, digest: str, *, deployment_id: str) -> None:
        # Recheck signature, binding and expiry before the durable claim.
        if self.verify(request, deployment_id=deployment_id) != digest:
            raise PermissionError("APPROVAL_CHANGED")
        try:
            claimed = self._claim(deployment_id, request.approval_id, digest)
        except Exception:
            raise PermissionError("APPROVAL_CLAIM_UNCERTAIN") from None
        if claimed is not True:
            raise PermissionError("APPROVAL_ALREADY_CONSUMED")


Adapter = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass
class EvidenceChain:
    records: list[EvidenceRecord] = field(default_factory=list)

    def append(
        self,
        *,
        plan_id: str,
        route_id: str,
        agent_id: str,
        decision_hash: str,
        request_hash: str,
        result_hash: str,
    ) -> EvidenceRecord:
        previous_hash = self.records[-1].evidence_hash if self.records else None
        body = {
            "index": len(self.records),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "plan_id": plan_id,
            "route_id": route_id,
            "agent_id": agent_id,
            "decision_hash": decision_hash,
            "request_hash": request_hash,
            "result_hash": result_hash,
            "previous_hash": previous_hash,
        }
        record = EvidenceRecord(
            index=body["index"],
            timestamp=datetime.fromisoformat(body["timestamp"]),
            plan_id=plan_id,
            route_id=route_id,
            agent_id=agent_id,
            decision_hash=decision_hash,
            request_hash=request_hash,
            result_hash=result_hash,
            previous_hash=previous_hash,
            evidence_hash=_hash(body),
        )
        self.records.append(record)
        return record


class SpacetimeRuntime:
    """Customer-owned N2N runtime. No central DSG service is required."""

    def __init__(
        self,
        *,
        deployment_id: str,
        license_verifier: LicenseVerifier,
        entitlement: Entitlement,
        approval_verifier: ApprovalVerifier | None = None,
    ) -> None:
        self.deployment_id = deployment_id
        self.license_verifier = license_verifier
        self.entitlement = entitlement
        if approval_verifier is not None:
            if type(approval_verifier) is not ApprovalVerifier:
                raise ValueError("APPROVAL_VERIFIER_INVALID")
            if approval_verifier._raw_key == license_verifier._key.public_bytes_raw():
                raise ValueError("APPROVAL_KEY_ROLE")
        self.approval_verifier = approval_verifier
        self.nodes: dict[str, Node] = {}
        self.routes: dict[str, Route] = {}
        self.plans: dict[str, Plan] = {}
        self.adapters: dict[str, Adapter] = {}
        self.evidence = EvidenceChain()

    def register_node(self, node: Node) -> None:
        if node.node_id in self.nodes:
            raise ValueError("DUPLICATE_NODE")
        self.nodes[node.node_id] = node

    def register_route(self, route: Route, adapter: Adapter) -> None:
        if route.route_id in self.routes:
            raise ValueError("DUPLICATE_ROUTE")
        source = self.nodes.get(route.source_node)
        target = self.nodes.get(route.target_node)
        if source is None or target is None:
            raise ValueError("ROUTE_NODE_MISSING")
        if route.capability not in target.capabilities:
            raise ValueError("TARGET_CAPABILITY_MISMATCH")
        if not self.entitlement.allowed_routes and self.entitlement.route_limit is not None:
            if len(self.routes) >= self.entitlement.route_limit:
                raise PermissionError("ROUTE_LIMIT_EXCEEDED")
        self.routes[route.route_id] = route
        self.adapters[route.route_id] = adapter

    def bind_plan(self, plan: Plan) -> str:
        missing = [route_id for route_id in plan.route_ids if route_id not in self.routes]
        if missing:
            raise ValueError("PLAN_ROUTE_MISSING")
        if plan.plan_id in self.plans:
            raise ValueError("DUPLICATE_PLAN")
        self.plans[plan.plan_id] = plan
        return plan.plan_hash

    def discover(self, capabilities: Iterable[str]) -> list[Node]:
        requested = set(capabilities)
        return sorted(
            [node for node in self.nodes.values() if requested.intersection(node.capabilities)],
            key=lambda node: node.node_id,
        )

    def authorize(self, request: ExecutionRequest) -> Decision:
        # Read-only eligibility; successful protected execution also needs
        # an atomic claim in execute. No consumption from plan inspection.
        return self._authorize(request)[0]

    def _authorize(self, request: ExecutionRequest) -> tuple[Decision, str | None]:
        approval_digest = None
        reason = "ALLOW"
        verdict: Verdict = "ALLOW"
        try:
            self.license_verifier.verify(
                self.entitlement,
                deployment_id=self.deployment_id,
            )
            plan = self.plans.get(request.plan_id)
            if plan is None:
                raise PermissionError("PLAN_NOT_FOUND")
            if request.plan_hash != plan.plan_hash:
                raise PermissionError("PLAN_HASH_MISMATCH")
            if request.route_id not in plan.route_ids:
                raise PermissionError("ROUTE_OUTSIDE_PLAN")
            if self.entitlement.allowed_routes:
                if request.route_id not in self.entitlement.allowed_routes:
                    raise PermissionError("ROUTE_NOT_LICENSED")
            elif self.entitlement.route_limit is None:
                raise PermissionError("ENTITLEMENT_SCOPE_INVALID")
            participants = [p for p in plan.participants if p.agent_id == request.agent.agent_id]
            if len(participants) != 1 or participants[0] != request.agent:
                raise PermissionError("AGENT_NOT_PLAN_BOUND")
            route = self.routes.get(request.route_id)
            if route is None:
                raise PermissionError("ROUTE_NOT_REGISTERED")
            if route.risk in {"high", "critical"} or route.approval_required:
                if not request.approval_id:
                    raise PermissionError("APPROVAL_REQUIRED")
                if self.approval_verifier is None:
                    raise PermissionError("APPROVAL_VERIFIER_REQUIRED")
                approval_digest = self.approval_verifier.verify(request, deployment_id=self.deployment_id)
            elif request.approval_id is not None:
                raise PermissionError("APPROVAL_ROUTE_MISMATCH")
        except Exception as exc:
            verdict = "BLOCK"
            reason = str(exc) or exc.__class__.__name__

        decision_body = {
            "verdict": verdict,
            "reason": reason,
            "plan_id": request.plan_id,
            "route_id": request.route_id,
            "agent_id": request.agent.agent_id,
            "request_hash": _hash(request.model_dump(mode="json")),
            "approval_receipt_sha256": approval_digest,
        }
        return Decision(
            verdict=verdict,
            reason=reason,
            plan_id=request.plan_id,
            route_id=request.route_id,
            decision_hash=_hash(decision_body),
        ), approval_digest

    def execute(self, request: ExecutionRequest) -> tuple[Decision, dict[str, Any] | None, EvidenceRecord | None]:
        # A frozen model may still contain a mutable nested payload. Snapshot
        # the exact JSON before authorization and never dispatch caller-owned bytes.
        request = ExecutionRequest.model_validate_json(request.model_dump_json())
        decision, approval_digest = self._authorize(request)
        if decision.verdict != "ALLOW":
            return decision, None, None

        adapter = self.adapters.get(request.route_id)
        if adapter is None:
            blocked = Decision(
                verdict="BLOCK",
                reason="ADAPTER_NOT_AVAILABLE",
                plan_id=request.plan_id,
                route_id=request.route_id,
                decision_hash=_hash({"previous": decision.decision_hash, "reason": "ADAPTER_NOT_AVAILABLE"}),
            )
            return blocked, None, None

        if approval_digest is not None:
            try:
                self.approval_verifier.consume(request, approval_digest, deployment_id=self.deployment_id)
            except Exception as exc:
                reason = str(exc) if type(exc) is PermissionError else "APPROVAL_CLAIM_UNCERTAIN"
                return Decision(
                    verdict="BLOCK", reason=reason, plan_id=request.plan_id,
                    route_id=request.route_id,
                    decision_hash=_hash({"previous": decision.decision_hash, "reason": reason}),
                ), None, None
        request_hash = _hash(request.payload)
        try:
            result = adapter(dict(request.payload))
            result_hash = _hash(result)
        except Exception as exc:
            blocked = Decision(
                verdict="BLOCK",
                reason=f"EXECUTION_FAILED:{exc.__class__.__name__}",
                plan_id=request.plan_id,
                route_id=request.route_id,
                decision_hash=_hash({"previous": decision.decision_hash, "reason": exc.__class__.__name__}),
            )
            return blocked, None, None

        record = self.evidence.append(
            plan_id=request.plan_id,
            route_id=request.route_id,
            agent_id=request.agent.agent_id,
            decision_hash=decision.decision_hash,
            request_hash=request_hash,
            result_hash=result_hash,
        )
        return decision, result, record

    def verify_evidence_chain(self) -> bool:
        previous: str | None = None
        for record in self.evidence.records:
            body = {
                "index": record.index,
                "timestamp": record.timestamp.isoformat(),
                "plan_id": record.plan_id,
                "route_id": record.route_id,
                "agent_id": record.agent_id,
                "decision_hash": record.decision_hash,
                "request_hash": record.request_hash,
                "result_hash": record.result_hash,
                "previous_hash": previous,
            }
            if record.previous_hash != previous or record.evidence_hash != _hash(body):
                return False
            previous = record.evidence_hash
        return True
