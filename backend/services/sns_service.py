"""Amazon SNS notifications for HIGH and CRITICAL events.

When USE_SNS is false or SNS_TOPIC_ARN is empty, publish_alert is not
called and the alert is stored as DISABLED. The application never reports
that an email was sent in that situation.

A failed publish is recorded as FAILED and does not stop log ingestion.
"""

import logging

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger("cc0502.sns")


class SnsService:
    """Publish alert messages to one configured SNS topic."""

    def __init__(self, settings):
        self.settings = settings
        self.enabled = settings.sns_enabled
        self._client = None

    @property
    def client(self):
        if self._client is None:
            self._client = boto3.client("sns", region_name=self.settings.aws_region)
        return self._client

    def publish_alert(self, alert):
        """Return SENT or FAILED. Callers only use this when SNS is enabled."""
        subject = "[CC0502] %s %s" % (alert["severity"], alert["event_type"])
        message = "\n".join(
            [
                "CC0502 security alert",
                "Severity: %s" % alert["severity"],
                "Alert ID: %s" % alert["alert_id"],
                "Event ID: %s" % alert["event_id"],
                "User: %s" % alert["user_id"],
                "Event type: %s" % alert["event_type"],
                "Time (UTC): %s" % alert["timestamp"],
                "Message: %s" % alert["message"],
                "",
                "This message was produced by a rule-based teaching monitor.",
            ]
        )
        try:
            self.client.publish(
                TopicArn=self.settings.sns_topic_arn,
                Subject=subject[:100],
                Message=message,
            )
            return "SENT"
        except (ClientError, BotoCoreError):
            logger.exception("SNS publish failed for %s", alert.get("alert_id"))
            return "FAILED"
