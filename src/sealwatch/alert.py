"""Deduplicated SMTP alerts for scans with findings or coverage problems."""

from __future__ import annotations

import hashlib
import smtplib
import ssl
import time
from email.message import EmailMessage
from pathlib import Path

from sealwatch.canon import canonical_json, parse_json
from sealwatch.store import atomic_write

DEDUP_SECONDS = 3600


def send_alert(
    state_dir: str | Path,
    *,
    host: str,
    port: int,
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    username: str | None = None,
    password: str | None = None,
    now: int | None = None,
) -> bool:
    """Send an alert over verified STARTTLS; dedupe identical content for one hour.

    Returns ``False`` when suppressed as a duplicate, ``True`` when delivered.
    State is written only after successful SMTP delivery.
    """
    current_time = int(time.time()) if now is None else now
    digest = hashlib.sha256(canonical_json({"subject": subject, "body": body})).hexdigest()
    marker = Path(state_dir) / "last-alert.json"
    if marker.exists():
        previous = parse_json(marker.read_bytes())
        if (
            isinstance(previous, dict)
            and previous.get("digest") == digest
            and isinstance(previous.get("claimed_time_s"), int)
            and 0 <= current_time - previous["claimed_time_s"] < DEDUP_SECONDS
        ):
            return False
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)
    context = ssl.create_default_context()
    with smtplib.SMTP(host, port, timeout=15) as client:
        client.ehlo()
        client.starttls(context=context)
        client.ehlo()
        if username is not None:
            if password is None:
                raise ValueError("SMTP password required when username is configured")
            client.login(username, password)
        client.send_message(message)
    atomic_write(marker, canonical_json({"digest": digest, "claimed_time_s": current_time}) + b"\n")
    return True
