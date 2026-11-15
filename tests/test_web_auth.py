import asyncio
import re

import httpx

from northharv.auth import authenticate, hash_password, verify_password
from northharv.web import app


def _run(coro):
    return asyncio.run(coro)


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "expected a CSRF token in the rendered form"
    return match.group(1)


def _client(address: str):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url=f"http://{address}",
        follow_redirects=False,
    )


def test_password_verifier_is_salted_and_default_login_works():
    first = hash_password("test-password")
    second = hash_password("test-password")
    assert first != second
    assert verify_password("test-password", first)
    assert not verify_password("wrong-password", first)
    assert authenticate("kaneki", "!@#!@#!@#")
    assert not authenticate("kaneki", "wrong-password")


def test_unauthenticated_routes_are_gated():
    async def scenario():
        async with _client("10.0.0.10") as client:
            page = await client.get("/")
            assert page.status_code == 303
            assert page.headers["location"].startswith("/login?next=%2F")

            api = await client.get("/api/stats")
            assert api.status_code == 401
            assert api.json() == {"detail": "Authentication required"}
            assert api.headers["cache-control"] == "no-store"

            static = await client.get("/static/css/style.css")
            assert static.status_code == 200

    _run(scenario())


def test_login_session_csrf_and_logout_flow():
    async def scenario():
        async with _client("10.0.0.11") as client:
            login = await client.get("/login?next=https://evil.example")
            assert login.status_code == 200
            assert 'value="/"' in login.text
            assert "!@#!@#!@#" not in login.text
            assert "httponly" in login.headers["set-cookie"].lower()
            assert "samesite=strict" in login.headers["set-cookie"].lower()
            token = _csrf(login.text)

            bad = await client.post(
                "/login",
                data={
                    "username": "kaneki",
                    "password": "wrong-password",
                    "csrf_token": token,
                    "next": "/",
                },
            )
            assert bad.status_code == 401
            assert "Invalid username or password." in bad.text

            token = _csrf(bad.text)
            good = await client.post(
                "/login",
                data={
                    "username": "kaneki",
                    "password": "!@#!@#!@#",
                    "csrf_token": token,
                    "next": "/",
                },
            )
            assert good.status_code == 303
            assert good.headers["location"] == "/"

            protected = await client.get("/api/has-data")
            assert protected.status_code == 200
            assert protected.headers["cache-control"] == "no-store"

            missing_csrf = await client.post("/api/feeds/sync")
            assert missing_csrf.status_code == 403
            assert missing_csrf.json() == {"detail": "CSRF validation failed"}

            dashboard = await client.get("/")
            logout_token = _csrf(dashboard.text)
            logout = await client.post("/logout", data={"csrf_token": logout_token})
            assert logout.status_code == 303
            assert logout.headers["location"] == "/login?logged_out=1"

            after_logout = await client.get("/")
            assert after_logout.status_code == 303

    _run(scenario())
