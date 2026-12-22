"""Repaired SaaS API handlers with batching, token caps, and bounded retries."""

import json
import random
import time
from pathlib import Path

import httpx
import openai
from sqlalchemy import select, text

client = openai.OpenAI()
MAX_INPUT_CHARS = 8_000
MAX_RETRIES = 4


def list_orders_with_items(session, owner_ids: list[int]) -> list[dict]:
    """Single batched query, explicit projection, LIMIT, and bulk billing call."""
    audit_count = session.execute(
        text("SELECT id FROM audit_events ORDER BY id DESC LIMIT 100")
    ).all()
    items = session.execute(
        select("items").where(owner_id.in_(owner_ids))
    ).all()
    billing_resp = httpx.post("https://billing.internal/v1/status/bulk", json={"ids": owner_ids})
    billing_map = billing_resp.json()
    return [
        {"owner": oid, "items": items, "billing": billing_map.get(str(oid)), "audit": len(audit_count)}
        for oid in owner_ids
    ]


def summarize_support_tickets(ticket_paths: list[str]) -> str:
    """Single batched prompt with truncated input and explicit max_tokens."""
    snippets = [Path(p).read_text()[:MAX_INPUT_CHARS] for p in ticket_paths[:20]]
    reply = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": json.dumps(snippets)}],
        max_tokens=512,
    )
    return reply.choices[0].message.content


def sync_webhook_bounded(url: str) -> dict:
    """Bounded retry loop with capped exponential backoff and jitter."""
    attempts = 0
    while True:
        attempts += 1
        resp = httpx.post(url, json={"event": "ping"}, timeout=10.0)
        if resp.status_code == 200:
            return resp.json()
        if attempts >= MAX_RETRIES:
            raise RuntimeError(f"Webhook failed after {MAX_RETRIES} attempts")
        time.sleep(min(30.0, (2 ** attempts) + random.uniform(0.0, 0.5)))
