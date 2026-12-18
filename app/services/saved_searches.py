"""
Saved searches are personal: every function takes the owner (the
logged-in user, from the API) and only ever sees that user's searches.
Someone else's saved search behaves exactly like one that doesn't exist.
"""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import SavedSearch, User


def create_saved_search(
    db: Session,
    *,
    owner: User,
    name: str,
    filters: dict,
) -> SavedSearch:
    name = name.strip()

    if not name:
        raise ValueError(
            "Saved search name cannot be empty"
        )

    # Only the owner's own names count: another user's search with the
    # same name is neither a clash nor revealed.
    existing = db.scalar(
        select(SavedSearch).where(
            SavedSearch.owner_id == owner.id,
            func.lower(SavedSearch.name)
            == name.lower(),
        )
    )

    if existing is not None:
        raise ValueError(
            f'Saved search "{name}" already exists'
        )

    saved_search = SavedSearch(
        name=name,
        owner_id=owner.id,
        created_by=owner.username,
        filters=filters,
    )

    db.add(saved_search)
    db.commit()
    db.refresh(saved_search)

    return saved_search


def list_saved_searches(
    db: Session,
    *,
    owner: User,
) -> list[SavedSearch]:
    statement = (
        select(SavedSearch)
        .where(
            SavedSearch.owner_id == owner.id
        )
        .order_by(
            SavedSearch.name
        )
    )

    return list(
        db.scalars(
            statement
        ).all()
    )


def get_saved_search(
    db: Session,
    *,
    owner: User,
    saved_search_id: int,
) -> SavedSearch:
    saved_search = db.scalar(
        select(SavedSearch).where(
            SavedSearch.id == saved_search_id,
            SavedSearch.owner_id == owner.id,
        )
    )

    # The same message whether it doesn't exist or isn't the owner's.
    if saved_search is None:
        raise ValueError(
            f"Saved search {saved_search_id} does not exist"
        )

    return saved_search


def delete_saved_search(
    db: Session,
    *,
    owner: User,
    saved_search_id: int,
) -> None:
    saved_search = get_saved_search(
        db,
        owner=owner,
        saved_search_id=saved_search_id,
    )

    db.delete(saved_search)
    db.commit()
