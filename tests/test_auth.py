"""Tests for authentication."""
import pytest


class TestRegister:
    def test_register_success(self, client):
        resp = client.post("/api/auth/register", json={
            "username": "newuser", "email": "new@example.com", "password": "password123"
        })
        assert resp.status_code == 200
        assert "access_token" in resp.cookies

    def test_register_duplicate_username(self, client, test_user):
        resp = client.post("/api/auth/register", json={
            "username": "testuser", "email": "other@example.com", "password": "password123"
        })
        assert resp.status_code == 400

    def test_register_short_password(self, client):
        resp = client.post("/api/auth/register", json={
            "username": "newuser", "email": "new@example.com", "password": "short"
        })
        assert resp.status_code == 400


class TestLogin:
    def test_login_success(self, client, test_user):
        resp = client.post("/api/auth/login", json={"username": "testuser", "password": "testpass123"})
        assert resp.status_code == 200
        assert "access_token" in resp.cookies

    def test_login_wrong_password(self, client, test_user):
        resp = client.post("/api/auth/login", json={"username": "testuser", "password": "wrongpass"})
        assert resp.status_code == 401

    def test_login_nonexistent_user(self, client):
        resp = client.post("/api/auth/login", json={"username": "ghost", "password": "password123"})
        assert resp.status_code == 401


class TestGetMe:
    def test_get_me_authenticated(self, auth_client):
        resp = auth_client.get("/api/auth/me")
        assert resp.status_code == 200
        data = resp.json()
        assert data["username"] == "testuser"

    def test_get_me_unauthenticated(self, client):
        resp = client.get("/api/auth/me")
        assert resp.status_code == 401


class TestLogout:
    def test_logout(self, auth_client):
        resp = auth_client.post("/api/auth/logout")
        assert resp.status_code == 200
