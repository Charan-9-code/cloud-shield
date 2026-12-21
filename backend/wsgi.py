"""WSGI entry point used by Gunicorn on EC2."""

from backend.app import create_app

app = create_app()
