"""Owner/Admin invite code management endpoints."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import Invite
from campfire_server.routers.schemas import RoleType
from campfire_server.security.deps import AuthContext, get_db, require_role
from campfire_server.security.tokens import hash_invite_code, invite_code_prefix

router = APIRouter(prefix="/api/v1/invites", tags=["invites"])


class CreateInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grants_role: RoleType = "member"
    expires_in_hours: int | None = Field(default=72, ge=1, le=24 * 365)
    max_uses: int | None = Field(default=1, ge=1, le=10_000)


class InvitePublic(BaseModel):
    """Invite metadata returned by list endpoints (never exposes plaintext code)."""

    id: UUID
    code_prefix: str
    grants_role: RoleType
    expires_at: datetime | None
    max_uses: int | None
    use_count: int
    revoked: bool
    created_at: datetime


class InviteCreatedResponse(InvitePublic):
    """One-time response returned when minting a new invite (includes plaintext code)."""

    code: str


def _invite_to_public(row: Invite) -> InvitePublic:
    return InvitePublic(
        id=row.id,
        code_prefix=row.code_prefix,
        grants_role=row.grants_role,  # type: ignore[arg-type]
        expires_at=row.expires_at,
        max_uses=row.max_uses,
        use_count=row.use_count,
        revoked=row.revoked,
        created_at=row.created_at,
    )


@router.post("", response_model=InviteCreatedResponse, status_code=status.HTTP_201_CREATED)
async def create_invite(
    payload: CreateInviteRequest,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> InviteCreatedResponse:
    if payload.grants_role == "guest":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot create invites granting the guest role",
        )
    if payload.grants_role in ("owner", "admin") and auth.role != "owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Only an owner can mint {payload.grants_role}-role invites",
        )
    raw_code = secrets.token_urlsafe(24)
    expires_at = (
        datetime.now(UTC) + timedelta(hours=payload.expires_in_hours)
        if payload.expires_in_hours is not None
        else None
    )
    invite = Invite(
        id=uuid4(),
        code_hash=hash_invite_code(raw_code),
        code_prefix=invite_code_prefix(raw_code),
        created_by=auth.user.id,
        grants_role=payload.grants_role,
        expires_at=expires_at,
        max_uses=payload.max_uses,
        use_count=0,
        revoked=False,
    )
    db.add(invite)
    await db.commit()
    await db.refresh(invite)
    return InviteCreatedResponse(
        id=invite.id,
        code=raw_code,
        code_prefix=invite.code_prefix,
        grants_role=invite.grants_role,  # type: ignore[arg-type]
        expires_at=invite.expires_at,
        max_uses=invite.max_uses,
        use_count=invite.use_count,
        revoked=invite.revoked,
        created_at=invite.created_at,
    )


@router.get("", response_model=list[InvitePublic])
async def list_invites(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[InvitePublic]:
    rows = (
        await db.execute(select(Invite).order_by(Invite.created_at.desc()))
    ).scalars().all()
    return [_invite_to_public(row) for row in rows]


@router.delete("/{invite_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_invite(
    invite_id: UUID,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    invite = await db.get(Invite, invite_id)
    if invite is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Invite not found",
        )
    if not invite.revoked:
        invite.revoked = True
        await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
