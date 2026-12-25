"""Owner/Admin invite code management endpoints."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import Invite
from campfire_server.routers.schemas import RoleType
from campfire_server.security.deps import AuthContext, get_db, require_role

router = APIRouter(prefix="/api/v1/invites", tags=["invites"])


class CreateInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grants_role: RoleType = "member"
    expires_in_hours: int | None = Field(default=72, ge=1, le=24 * 365)
    max_uses: int | None = Field(default=1, ge=1, le=10_000)


class InvitePublic(BaseModel):
    code: str
    grants_role: RoleType
    expires_at: datetime | None
    max_uses: int | None
    use_count: int
    revoked: bool
    created_at: datetime


def _invite_to_public(row: Invite) -> InvitePublic:
    return InvitePublic(
        code=row.code,
        grants_role=row.grants_role,  # type: ignore[arg-type]
        expires_at=row.expires_at,
        max_uses=row.max_uses,
        use_count=row.use_count,
        revoked=row.revoked,
        created_at=row.created_at,
    )


@router.post("", response_model=InvitePublic, status_code=status.HTTP_201_CREATED)
async def create_invite(
    payload: CreateInviteRequest,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> InvitePublic:
    if payload.grants_role == "owner" and auth.role != "owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only an owner can mint owner-role invites",
        )
    expires_at = (
        datetime.now(UTC) + timedelta(hours=payload.expires_in_hours)
        if payload.expires_in_hours is not None
        else None
    )
    invite = Invite(
        code=secrets.token_urlsafe(24),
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
    return _invite_to_public(invite)


@router.get("", response_model=list[InvitePublic])
async def list_invites(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[InvitePublic]:
    rows = (
        await db.execute(select(Invite).order_by(Invite.created_at.desc()))
    ).scalars().all()
    return [_invite_to_public(row) for row in rows]


@router.delete("/{code}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_invite(
    code: str,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    invite = await db.get(Invite, code)
    if invite is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Invite code not found",
        )
    if not invite.revoked:
        invite.revoked = True
        await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
