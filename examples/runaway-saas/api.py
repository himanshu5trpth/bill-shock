"""Defective SaaS API handlers intentionally packed with runaway cloud cost bugs."""

from pathlib import Path
import httpx
import openai
from sqlalchemy import select, text


client = openai.OpenAI()


def list_orders_with_items(session, owner_ids: list[int]) -> list[dict]:
    """Triggers BS-PY-001 (N+1 SQLAlchemy query inside loop) and BS-PY-006 (SELECT *)."""
    raw_rows = session.execute(text("SELECT * FROM audit_events")).all()
    results = []
    for owner_id in owner_ids:
        items = session.execute(select("items").where(owner_id == owner_id)).all()
        resp = httpx.get(f"https://billing.internal/v1/status/{owner_id}")
        results.append({"owner": owner_id, "items": items, "billing": resp.json(), "audit": len(raw_rows)})
    return results


def summarize_support_tickets(ticket_paths: list[str]) -> list[str]:
    """Triggers BS-PY-003 (LLM call in loop) and BS-PY-005 (missing max_tokens + unbounded .read())."""
    summaries = []
    for path in ticket_paths:
        body = Path(path).read_text()
        reply = client.chat.completions.create(
            model="gpt-4o",
            messages=[{"role": "user", "content": body}],
        )
        summaries.append(reply.choices[0].message.content)
    return summaries


def sync_webhook_forever(url: str) -> dict:
    """Triggers BS-PY-004 (while True retry loop with no max_retries or backoff)."""
    while True:
        resp = httpx.post(url, json={"event": "ping"})
        if resp.status_code == 200:
            return resp.json()
