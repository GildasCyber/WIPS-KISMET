import smtplib

from email.mime.text import MIMEText

from config import (
    SMTP_SERVER,
    SMTP_PORT,
    EMAIL_USERNAME,
    EMAIL_PASSWORD,
    EMAIL_RECIPIENT
)


class EmailNotifier:

    def send(self, subject, body):

        msg = MIMEText(body)

        msg["Subject"] = subject
        msg["From"] = EMAIL_USERNAME
        msg["To"] = EMAIL_RECIPIENT

        with smtplib.SMTP(
            SMTP_SERVER,
            SMTP_PORT
        ) as server:

            server.starttls()

            server.login(
                EMAIL_USERNAME,
                EMAIL_PASSWORD
            )

            server.sendmail(
                EMAIL_USERNAME,
                EMAIL_RECIPIENT,
                msg.as_string()
            )