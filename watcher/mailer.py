"""Email helpers: SMTP send + signed review links for the Cloudflare Worker.

Env (GitHub secrets in Actions, %LOCALAPPDATA%\\ioc-watcher\\curator.env on the laptop):
    SMTP_USER, SMTP_PASS           Gmail address + Google app password (or any SMTP account)
    SMTP_HOST, SMTP_PORT           default smtp.gmail.com : 465 (implicit TLS)
    EMAIL_TO                       where the review emails go (default SMTP_USER)
    WORKER_URL                     https://ioc-watcher-review.<you>.workers.dev
    LINK_SECRET                    long random string, same value as the Worker secret

A link only *opens* a review page; nothing changes until a button on that page is pressed (POST),
so mail scanners that pre-fetch links cannot approve anything.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .common import env, log


def configured() -> bool:
    return bool(env("SMTP_USER") and env("SMTP_PASS") and env("WORKER_URL") and env("LINK_SECRET"))


def sign(kind: str, ids: str) -> str:
    """kind: p (one IOC proposal) · b (batch of IOC proposals, ids joined by '.') · c (curator proposal)."""
    return hmac.new(env("LINK_SECRET").encode(), f"{kind}:{ids}".encode(), hashlib.sha256).hexdigest()[:32]


def link(kind: str, ids: str) -> str:
    base = env("WORKER_URL").rstrip("/")
    q = f"?ids={ids}" if kind == "b" else ""
    path = f"/{kind}/{ids}" if kind != "b" else "/b"
    sep = "&" if q else "?"
    return f"{base}{path}{q}{sep}t={sign(kind, ids)}"


def send(subject: str, text: str, html_body: str | None = None) -> None:
    user, pw = env("SMTP_USER"), env("SMTP_PASS")
    host, port = env("SMTP_HOST", "smtp.gmail.com"), int(env("SMTP_PORT", "465") or 465)
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"IOC Watcher <{user}>"
    msg["To"] = env("EMAIL_TO") or user
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain="ioc-watcher.local")
    msg.set_content(text)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    ctx = ssl.create_default_context()
    if port == 465:
        with smtplib.SMTP_SSL(host, port, context=ctx, timeout=60) as s:
            s.login(user, pw)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=60) as s:
            s.starttls(context=ctx)
            s.login(user, pw)
            s.send_message(msg)
    log(f"emailed: {subject}")


def esc(s) -> str:
    return html.escape(str(s or ""), quote=True)
