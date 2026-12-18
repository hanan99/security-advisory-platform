"""
A client's contract type (clients.contract_type, encrypted; the Clients
page and the client page offer Analisi, Analisi+Remediation, Nessun
contratto, Non rinnovato, PatchingManagement; the API takes free text).

"Analysis only" = "Analisi" (spaces and case ignored): no remediation
time for that client -- setting it Updated asks for none, the time
pencil isn't offered, and reports always count remediation 0 for it
(its old times stay stored). Every other value, or none, keeps
remediation. Always the client's current contract: changing it changes
past reports too (no history of contract types).
"""

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Client

ANALYSIS_ONLY = "analisi"


def is_analysis_only(contract_type: str | None) -> bool:
    return "".join(str(contract_type or "").split()).lower() == ANALYSIS_ONLY


def client_is_analysis_only(db: Session, client_id: int | None) -> bool:
    if client_id is None:
        return False
    client = db.get(Client, client_id)
    return client is not None and is_analysis_only(client.contract_type)


def analysis_only_clients(db: Session, client_ids: Iterable[int]) -> set[int]:
    """Of these clients, the "Analysis only" ones (ids only; the contract
    type is decrypted in the app, never filtered in SQL)."""
    ids = sorted({int(c) for c in client_ids if c is not None})
    found: set[int] = set()
    for start in range(0, len(ids), 5000):
        for client in db.scalars(select(Client).where(Client.id.in_(ids[start:start + 5000]))):
            if is_analysis_only(client.contract_type):
                found.add(client.id)
    return found
