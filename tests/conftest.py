import os

import pytest
from moto import mock_aws

from backend.app import create_app
from backend.utils.security import hash_password


@pytest.fixture
def app():
    os.environ["SECRET_KEY"] = "test-secret-key-for-cc0502"
    os.environ["DATA_SOURCE"] = "dynamodb"
    os.environ["AWS_ACCESS_KEY_ID"] = "testing"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
    os.environ["AWS_SESSION_TOKEN"] = "testing"
    os.environ["AWS_REGION"] = "ap-south-1"
    os.environ["AWS_DEFAULT_REGION"] = "ap-south-1"
    os.environ["DYNAMODB_TABLE"] = "SecurityEvents"
    os.environ["DYNAMODB_ENDPOINT_URL"] = ""
    os.environ["USE_SNS"] = "false"
    os.environ["SNS_TOPIC_ARN"] = ""
    os.environ["ADMIN_USERNAME"] = "admin"
    os.environ["ADMIN_PASSWORD_HASH"] = hash_password("ChangeMe123!")
    os.environ["FAILED_LOGIN_THRESHOLD"] = "5"
    os.environ["FAILED_LOGIN_WINDOW_MINUTES"] = "10"
    os.environ["SUSPICIOUS_IPS"] = "203.0.113.50,198.51.100.23,192.0.2.77"
    os.environ["CC0502_ALLOW_CREATE_TABLE"] = "true"
    with mock_aws():
        application = create_app()
        application.config["TESTING"] = True
        yield application


@pytest.fixture
def client(app):
    return app.test_client()


class AuthedClient:
    def __init__(self, client, token):
        self.client = client
        self.token = token

    def get(self, path, **kwargs):
        return self.client.get(path, **kwargs)

    def post(self, path, **kwargs):
        headers = kwargs.pop("headers", {})
        headers["X-CSRF-Token"] = self.token
        return self.client.post(path, headers=headers, **kwargs)


@pytest.fixture
def auth(client):
    response = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "ChangeMe123!"},
    )
    assert response.status_code == 200
    return AuthedClient(client, response.get_json()["csrf_token"])
