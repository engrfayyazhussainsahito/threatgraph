"""Graph endpoints: browse nodes, expand neighbors, shared infrastructure, relationship detail,
saved views and export. All read endpoints are open to any signed-in user."""

from __future__ import annotations

import json
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db
from app.core import audit
from app.db.base import utcnow
from app.db.models import Document, Edge, Evidence, Node, Role, SavedGraphView, User, Verdict
from app.graph import queries
from app.graph.builder import RELATION_INFO
from app.graph.queries import Filters, Subgraph

router = APIRouter(prefix="/graph", tags=["graph"])
SUBTYPES = ("ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "cve")
MAX_VIEWS_PER_USER = 50
EDGE_EVIDENCE_LIMIT = 100


# --------------------------------------------------------------------------- schemas
class GraphNodeOut(BaseModel):
    id: int
    type: str
    subtype: str | None
    value: str
    verdict: str
    tags: list[str]
    simulated: bool
    first_seen: datetime | None
    last_seen: datetime | None
    degree: int
    evidence_count: int


class GraphEdgeOut(BaseModel):
    id: int
    source: int
    target: int
    relation_type: str
    relation_label: str
    kind: str
    confidence: float
    explanation: str
    first_seen: datetime | None
    last_seen: datetime | None
    evidence_count: int
    document_count: int
    simulated: bool


class GraphOut(BaseModel):
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    truncated: bool = False
    notes: list[str] = []


class NodePage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[GraphNodeOut]


class RelationTypeOut(BaseModel):
    relation_type: str
    label: str
    kind: str
    rule: str


class EdgeEvidenceOut(BaseModel):
    id: int
    document_id: int | None
    document_title: str | None
    location: dict | None
    evidence_text: str
    confidence: float
    extracted_by: str
    created_at: datetime


class EdgeDetail(GraphEdgeOut):
    source_node: GraphNodeOut
    target_node: GraphNodeOut
    rule: str
    evidence: list[EdgeEvidenceOut]
    evidence_shown: int


class PivotNeighbor(BaseModel):
    id: int
    value: str
    subtype: str | None
    verdict: str
    relation_types: list[str]


class PivotDocument(BaseModel):
    id: int
    title: str
    published_at: datetime | None
    collected_at: datetime
    simulated: bool
    neighbors: list[PivotNeighbor]


class Pivot(BaseModel):
    node: GraphNodeOut
    document_count: int
    documents: list[PivotDocument]
    neighbor_total: int
    score: float
    explanation: str


class SharedInfrastructureOut(BaseModel):
    min_documents: int
    pivots: list[Pivot]
    excluded_non_public: int
    note: str


class ViewFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    relation_type: list[str] = Field(default_factory=list, max_length=10)
    subtype: list[str] = Field(default_factory=list, max_length=10)
    verdict: list[Verdict] = Field(default_factory=list, max_length=5)
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)

    @field_validator("relation_type")
    @classmethod
    def _relations(cls, v: list[str]) -> list[str]:
        if any(r not in RELATION_INFO for r in v):
            raise ValueError("unknown relation type")
        return v

    @field_validator("subtype")
    @classmethod
    def _subtypes(cls, v: list[str]) -> list[str]:
        if any(s not in SUBTYPES for s in v):
            raise ValueError("unknown indicator type")
        return v


class Position(BaseModel):
    model_config = ConfigDict(extra="forbid")
    x: float = Field(ge=-1e6, le=1e6)
    y: float = Field(ge=-1e6, le=1e6)


class ViewLayout(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_ids: list[int] = Field(default_factory=list, max_length=queries.MAX_NODES)
    positions: dict[str, Position] = Field(default_factory=dict, max_length=queries.MAX_NODES)

    @field_validator("node_ids")
    @classmethod
    def _positive(cls, v: list[int]) -> list[int]:
        if any(i < 1 for i in v):
            raise ValueError("node ids must be positive")
        return list(dict.fromkeys(v))

    @field_validator("positions")
    @classmethod
    def _numeric_keys(cls, v: dict[str, Position]) -> dict[str, Position]:
        if any(not k.isdigit() for k in v):
            raise ValueError("position keys must be node ids")
        return v


class ViewIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    filters: ViewFilters = Field(default_factory=ViewFilters)
    layout: ViewLayout = Field(default_factory=ViewLayout)
    overwrite: bool = False

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v


class ViewOut(BaseModel):
    id: int
    name: str
    filters: ViewFilters
    layout: ViewLayout
    created_at: datetime
    updated_at: datetime


class ViewLoaded(ViewOut):
    graph: GraphOut
    missing_node_ids: list[int]


# --------------------------------------------------------------------------- helpers
def _filters(
    relation_type: list[str],
    min_confidence: float,
    subtype: list[str],
    verdict: list[str],
    simulated: bool | None = None,
) -> Filters:
    return Filters(relation_type, min_confidence, subtype, verdict, simulated)


def _graph_out(db: Session, sub: Subgraph) -> GraphOut:
    return GraphOut(
        nodes=queries.node_dicts(db, sub.nodes),
        edges=queries.edge_dicts(db, sub.edges),
        truncated=sub.truncated,
        notes=sub.notes,
    )


def _view_out(view: SavedGraphView) -> ViewOut:
    return ViewOut(
        id=view.id,
        name=view.name,
        filters=ViewFilters(**(view.filters or {})),
        layout=ViewLayout(**(view.layout or {})),
        created_at=view.created_at,
        updated_at=view.updated_at,
    )


def _own_view(db: Session, view_id: int, user: User) -> SavedGraphView:
    view = db.get(SavedGraphView, view_id)
    if view is None or (view.user_id != user.id and user.role != Role.ADMIN.value):
        raise HTTPException(404, "view not found")  # same answer for "missing" and "someone else's"
    return view


def _parse_ids(raw: str | None) -> list[int]:
    if not raw:
        return []
    try:
        ids = [int(x) for x in raw.split(",") if x.strip()]
    except ValueError as exc:
        raise HTTPException(422, "node_ids must be comma-separated integers") from exc
    if len(ids) > queries.EXPORT_MAX_NODES or any(i < 1 for i in ids):
        raise HTTPException(422, f"node_ids must be 1..{queries.EXPORT_MAX_NODES} positive integers")
    return ids


# --------------------------------------------------------------------------- nodes
@router.get("/relation-types", response_model=list[RelationTypeOut])
def relation_types(_: User = Depends(get_current_user)) -> list[RelationTypeOut]:
    return [RelationTypeOut(relation_type=k, **v) for k, v in RELATION_INFO.items()]


@router.get("/nodes", response_model=NodePage)
def list_nodes(
    q: str | None = Query(None, max_length=200),
    subtype: list[str] = Query(default=[]),
    verdict: list[Verdict] = Query(default=[]),
    document_id: int | None = None,
    simulated: bool | None = None,
    min_degree: int = Query(0, ge=0, le=100000),
    sort: str = Query("degree", pattern="^(degree|recent|value)$"),
    limit: int = Query(25, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> NodePage:
    if any(s not in SUBTYPES for s in subtype):
        raise HTTPException(422, "unknown indicator type")
    from sqlalchemy import union_all

    ends = union_all(
        select(Edge.src_node_id.label("nid"), Edge.id.label("eid")),
        select(Edge.dst_node_id.label("nid"), Edge.id.label("eid")),
    ).subquery()
    deg = select(ends.c.nid.label("nid"), func.count(ends.c.eid).label("d")).group_by(ends.c.nid).subquery()
    degree = func.coalesce(deg.c.d, 0)
    stmt = select(Node, degree.label("d")).join(deg, deg.c.nid == Node.id, isouter=True)
    conds = []
    if subtype:
        conds.append(Node.subtype.in_(subtype))
    if verdict:
        conds.append(Node.verdict.in_([v.value for v in verdict]))
    if simulated is not None:
        conds.append(Node.simulated.is_(simulated))
    if min_degree:
        conds.append(degree >= min_degree)
    if q and q.strip():
        like = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conds.append(Node.canonical_value.ilike(f"%{like}%", escape="\\"))
    if document_id is not None:
        conds.append(
            Node.id.in_(
                select(Evidence.node_id).where(
                    Evidence.document_id == document_id, Evidence.node_id.is_not(None)
                )
            )
        )
    total = db.scalar(select(func.count()).select_from(stmt.where(*conds).subquery())) or 0
    order = {
        "degree": (degree.desc(), Node.id),
        "recent": (Node.last_seen.desc(), Node.id),
        "value": (Node.canonical_value,),
    }
    rows = db.execute(stmt.where(*conds).order_by(*order[sort]).limit(limit).offset(offset)).all()
    items = queries.node_dicts(db, [r[0] for r in rows])
    return NodePage(total=total, limit=limit, offset=offset, items=[GraphNodeOut(**i) for i in items])


@router.get("/subgraph", response_model=GraphOut)
def get_subgraph(
    node_ids: str = Query(..., min_length=1, max_length=4000),
    relation_type: list[str] = Query(default=[]),
    min_confidence: float = Query(0.0, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> GraphOut:
    """The given nodes (those that exist) and every relationship between them, for drawing."""
    ids = _parse_ids(node_ids)
    if len(ids) > queries.MAX_NODES:
        raise HTTPException(422, f"at most {queries.MAX_NODES} nodes can be drawn at once")
    if any(r not in RELATION_INFO for r in relation_type):
        raise HTTPException(422, "unknown relation type")
    sub = queries.subgraph_for(db, ids, Filters(relation_types=relation_type, min_confidence=min_confidence))
    return _graph_out(db, sub)


@router.get("/nodes/{node_id}", response_model=GraphNodeOut)
def get_node(
    node_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)
) -> GraphNodeOut:
    node = db.get(Node, node_id)
    if node is None:
        raise HTTPException(404, "node not found")
    return GraphNodeOut(**queries.node_dicts(db, [node])[0])


@router.get("/nodes/{node_id}/neighbors", response_model=GraphOut)
def neighbors(
    node_id: int,
    depth: int = Query(1, ge=1, le=queries.MAX_DEPTH),
    limit: int = Query(50, ge=1, le=queries.MAX_NODES),
    relation_type: list[str] = Query(default=[]),
    min_confidence: float = Query(0.0, ge=0.0, le=1.0),
    subtype: list[str] = Query(default=[]),
    verdict: list[Verdict] = Query(default=[]),
    simulated: bool | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> GraphOut:
    if any(r not in RELATION_INFO for r in relation_type):
        raise HTTPException(422, "unknown relation type")
    if any(s not in SUBTYPES for s in subtype):
        raise HTTPException(422, "unknown indicator type")
    f = _filters(relation_type, min_confidence, subtype, [v.value for v in verdict], simulated)
    sub = queries.expand(db, node_id, depth, limit, f)
    if sub is None:
        raise HTTPException(404, "node not found")
    return _graph_out(db, sub)


# --------------------------------------------------------------------------- relationships
@router.get("/edges/{edge_id}", response_model=EdgeDetail)
def get_edge(edge_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> EdgeDetail:
    edge = db.get(Edge, edge_id)
    if edge is None:
        raise HTTPException(404, "relationship not found")
    base = queries.edge_dicts(db, [edge])[0]
    nodes = {
        n["id"]: n
        for n in queries.node_dicts(db, [db.get(Node, edge.src_node_id), db.get(Node, edge.dst_node_id)])
    }
    rows = db.execute(
        select(Evidence, Document.title)
        .join(Document, Document.id == Evidence.document_id, isouter=True)
        .where(Evidence.edge_id == edge.id)
        .order_by(Evidence.confidence.desc(), Evidence.id)
        .limit(EDGE_EVIDENCE_LIMIT)
    ).all()
    evidence = [
        EdgeEvidenceOut(
            id=ev.id,
            document_id=ev.document_id,
            document_title=title,
            location=ev.location,
            evidence_text=ev.evidence_text,
            confidence=ev.confidence,
            extracted_by=ev.extracted_by,
            created_at=ev.created_at,
        )
        for ev, title in rows
    ]
    return EdgeDetail(
        **base,
        source_node=GraphNodeOut(**nodes[edge.src_node_id]),
        target_node=GraphNodeOut(**nodes[edge.dst_node_id]),
        rule=RELATION_INFO.get(edge.relation_type, {}).get("rule", ""),
        evidence=evidence,
        evidence_shown=len(evidence),
    )


# --------------------------------------------------------------------------- shared infrastructure
@router.get("/shared-infrastructure", response_model=SharedInfrastructureOut)
def shared_infrastructure(
    min_documents: int = Query(2, ge=2, le=50),
    subtype: list[str] = Query(default=[]),
    limit: int = Query(25, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> SharedInfrastructureOut:
    if any(s not in queries.PIVOT_SUBTYPES for s in subtype):
        raise HTTPException(422, "pivot type must be ipv4, ipv6 or domain")
    return SharedInfrastructureOut(**queries.shared_infrastructure(db, min_documents, subtype, limit))


# --------------------------------------------------------------------------- saved views
@router.get("/views", response_model=list[ViewOut])
def list_views(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> list[ViewOut]:
    rows = db.scalars(
        select(SavedGraphView)
        .where(SavedGraphView.user_id == user.id)
        .order_by(SavedGraphView.updated_at.desc())
    )
    return [_view_out(v) for v in rows]


@router.post("/views", response_model=ViewOut, status_code=201)
def save_view(
    body: ViewIn, request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user)
) -> ViewOut:
    existing = db.scalar(
        select(SavedGraphView).where(SavedGraphView.user_id == user.id, SavedGraphView.name == body.name)
    )
    now = utcnow()
    if existing is not None:
        if not body.overwrite:
            raise HTTPException(409, "a view with that name already exists")
        existing.filters, existing.layout = (
            body.filters.model_dump(mode="json"),
            body.layout.model_dump(mode="json"),
        )
        existing.updated_at = now
        view = existing
    else:
        if (
            db.scalar(select(func.count(SavedGraphView.id)).where(SavedGraphView.user_id == user.id)) or 0
        ) >= MAX_VIEWS_PER_USER:
            raise HTTPException(
                409, f"you can keep at most {MAX_VIEWS_PER_USER} saved views; delete one first"
            )
        view = SavedGraphView(
            user_id=user.id,
            name=body.name,
            filters=body.filters.model_dump(mode="json"),
            layout=body.layout.model_dump(mode="json"),
            created_at=now,
            updated_at=now,
        )
        db.add(view)
    try:
        db.commit()
    except IntegrityError as exc:  # two requests racing on the same name
        db.rollback()
        raise HTTPException(409, "a view with that name already exists") from exc
    audit.record(
        db,
        action="graph.view_save",
        request=request,
        user=user,
        target=f"view:{view.id}",
        detail=f"nodes={len(body.layout.node_ids)}",
    )
    return _view_out(view)


@router.get("/views/{view_id}", response_model=ViewLoaded)
def load_view(
    view_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)
) -> ViewLoaded:
    view = _own_view(db, view_id, user)
    out = _view_out(view)
    sub = queries.subgraph_for(db, out.layout.node_ids)
    found = {n.id for n in sub.nodes}
    return ViewLoaded(
        **out.model_dump(),
        graph=_graph_out(db, sub),
        missing_node_ids=[i for i in out.layout.node_ids if i not in found],
    )


@router.delete("/views/{view_id}", status_code=204)
def delete_view(
    view_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user)
) -> Response:
    view = _own_view(db, view_id, user)
    db.delete(view)
    db.commit()
    audit.record(db, action="graph.view_delete", request=request, user=user, target=f"view:{view_id}")
    return Response(status_code=204)


# --------------------------------------------------------------------------- export
@router.get("/export")
def export_graph(
    request: Request,
    format: str = Query("json", pattern="^(json|csv)$"),
    node_ids: str | None = Query(None, max_length=40000),
    view_id: int | None = None,
    relation_type: list[str] = Query(default=[]),
    min_confidence: float = Query(0.0, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    if any(r not in RELATION_INFO for r in relation_type):
        raise HTTPException(422, "unknown relation type")
    f = Filters(relation_types=relation_type, min_confidence=min_confidence)
    ids = _parse_ids(node_ids)
    if view_id is not None:
        ids = ids or _view_out(_own_view(db, view_id, user)).layout.node_ids
    if ids:
        sub = queries.subgraph_for(db, ids, f)
        scope = f"{len(ids)} selected nodes"
    else:
        nodes = list(db.scalars(select(Node).order_by(Node.id).limit(queries.EXPORT_MAX_NODES + 1)))
        truncated = len(nodes) > queries.EXPORT_MAX_NODES
        sub = queries.subgraph_for(db, [n.id for n in nodes[: queries.EXPORT_MAX_NODES]], f)
        sub.truncated = truncated
        scope = "entire graph"
    if len(sub.edges) > queries.EXPORT_MAX_EDGES:
        sub.edges, sub.truncated = sub.edges[: queries.EXPORT_MAX_EDGES], True
    now = utcnow()
    audit.record(
        db,
        action="graph.export",
        request=request,
        user=user,
        detail=f"format={format} scope={scope} nodes={len(sub.nodes)} edges={len(sub.edges)}",
    )
    stamp = now.strftime("%Y%m%d-%H%M%S")
    if format == "csv":
        body, mime = queries.edges_csv(db, sub), "text/csv; charset=utf-8"
    else:
        body = json.dumps(queries.export_json(db, sub, now, user.email), indent=2, default=str)
        mime = "application/json"
    return Response(
        body,
        media_type=mime,
        headers={"Content-Disposition": f'attachment; filename="threatgraph-export-{stamp}.{format}"'},
    )
