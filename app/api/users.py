"""The users list for the assignment dropdowns: id and display name of
the active users who can be assigned (not Control room), nothing else."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.services.roles import ASSIGNABLE_ROLES

router = APIRouter(
    prefix="/api/users",
    tags=["users"],
    dependencies=[Depends(get_current_user)],
)


class UserOption(BaseModel):
    id: int
    name: str


@router.get("/", response_model=list[UserOption])
def list_users(db: Session = Depends(get_db)):
    return [
        UserOption(id=user_id, name=name)
        for user_id, name in db.execute(
            select(User.id, User.username)
            .where(User.is_active.is_(True), User.role.in_(ASSIGNABLE_ROLES))
            .order_by(func.lower(User.username))
        ).all()
    ]
