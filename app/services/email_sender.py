"""
This file has only one responsibility:

subject + body + recipients
            ↓
          SMTP
            ↓
          email
"""

import smtplib
from email.message import EmailMessage


def send_email(
    *,
    smtp_host: str,
    smtp_port: int,
    sender: str,
    recipients: list[str],
    subject: str,
    body: str,
    username: str | None = None,
    password: str | None = None,
    use_starttls: bool = True,
) -> None:
    if not recipients:
        raise ValueError(
            "At least one recipient is required"
        )

    message = EmailMessage()
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject

    message.set_content(body)

    with smtplib.SMTP(
        smtp_host,
        smtp_port,
        timeout=30,
    ) as smtp:
        if use_starttls:
            smtp.starttls()

        if username is not None:
            if password is None:
                raise ValueError(
                    "SMTP password is required "
                    "when username is provided"
                )

            smtp.login(
                username,
                password,
            )

        smtp.send_message(message)