"""The "Done on" field of the status and time-spent requests
(app/services/item_done_on.py)."""

from fastapi import HTTPException
from pydantic import BaseModel

from app.services import item_done_on


class DoneOnIn(BaseModel):
    # YYYY-MM-DD (Europe/Rome), today or earlier; "" removes it.
    date: str = ""
    # The Calendar's slot start times ("08:30", ...); none: just the day.
    slots: list[str] = []


def parse_done_on_or_400(value: DoneOnIn | None):
    """item_done_on.parse, 400 when it isn't valid."""
    try:
        return item_done_on.parse(value.model_dump() if value is not None else None)
    except item_done_on.DoneOnError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
