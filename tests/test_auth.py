import re

import pyotp
import pytest

import app as app_module


@pytest.fixture
def client(tmp_path):
    app_module.DATABASE = str(tmp_path / "test.db")
    app_module.init_db()
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


def register(client, user="alice", pw="correct-horse-battery"):
    return client.post("/register", data={"username": user, "password": pw, "confirm": pw})


def login(client, user="alice", pw="correct-horse-battery"):
    return client.post("/login", data={"username": user, "password": pw})


def enable_2fa(client):
    page = client.get("/2fa/setup").get_data(as_text=True)
    secret = re.search(r'<code id="secret">([A-Z2-7]+)</code>', page).group(1)
    result = client.post("/2fa/setup", data={"code": pyotp.TOTP(secret).now()})
    codes = re.findall(r"<code>([0-9a-f]{4}-[0-9a-f]{4})</code>", result.get_data(as_text=True))
    return secret, codes


def test_register_and_login(client):
    register(client)
    result = login(client)
    assert result.headers["Location"].endswith("/dashboard")
    assert "not enabled" in client.get("/dashboard").get_data(as_text=True)


def test_short_password_rejected(client):
    result = register(client, pw="short")
    assert "at least 10" in result.get_data(as_text=True)


def test_dashboard_needs_login(client):
    assert client.get("/dashboard").status_code == 302


def test_enable_2fa_gives_backup_codes(client):
    register(client)
    login(client)
    secret, codes = enable_2fa(client)
    assert len(codes) == 8


def test_login_needs_code_when_2fa_on(client):
    register(client)
    login(client)
    secret, codes = enable_2fa(client)
    client.post("/logout")
    result = login(client)
    assert result.headers["Location"].endswith("/verify")
    assert client.get("/dashboard").status_code == 302
    result = client.post("/verify", data={"code": pyotp.TOTP(secret).now()})
    assert result.headers["Location"].endswith("/dashboard")


def test_wrong_code_rejected(client):
    register(client)
    login(client)
    enable_2fa(client)
    client.post("/logout")
    login(client)
    result = client.post("/verify", data={"code": "000000"})
    assert "Invalid code" in result.get_data(as_text=True)


def test_backup_code_works_once(client):
    register(client)
    login(client)
    secret, codes = enable_2fa(client)
    client.post("/logout")
    login(client)
    assert client.post("/verify", data={"code": codes[0]}).status_code == 302
    client.post("/logout")
    login(client)
    result = client.post("/verify", data={"code": codes[0]})
    assert "Invalid code" in result.get_data(as_text=True)


def test_lockout_after_failures(client):
    register(client)
    for i in range(5):
        login(client, pw="wrong-password-123")
    result = login(client)
    assert "locked" in result.get_data(as_text=True)
