"""Application errors that are safe to show to an administrator."""


class AppError(Exception):
    """A predictable failure with a message that can be returned to the browser."""

    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class DuplicateEventError(Exception):
    """Raised when an event_id was already stored."""
