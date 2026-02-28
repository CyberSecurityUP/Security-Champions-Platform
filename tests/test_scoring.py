"""Tests for scoring engine."""
import pytest
from app.scoring.engine import calculate_level, calculate_penalty, award_points, update_user_score
from app.models import User, Lab, UserProgress
from app.auth.utils import get_password_hash


class TestCalculateLevel:
    @pytest.mark.parametrize("score, expected", [
        (0, "Script Kiddie"),
        (200, "Script Kiddie"),
        (201, "Packet Sniffer"),
        (500, "Packet Sniffer"),
        (501, "Buffer Overflower"),
        (1000, "Buffer Overflower"),
        (1001, "Rootkit Hunter"),
        (2000, "Rootkit Hunter"),
        (2001, "Shadow Broker"),
        (5000, "Shadow Broker"),
    ])
    def test_level_thresholds(self, score, expected):
        assert calculate_level(score) == expected


class TestCalculatePenalty:
    def test_first_attempt_full(self):
        assert calculate_penalty(100, 1) == 100

    def test_second_attempt_10pct(self):
        assert calculate_penalty(100, 2) == 90

    def test_third_attempt_20pct(self):
        assert calculate_penalty(100, 3) == 80

    def test_max_penalty_50pct(self):
        assert calculate_penalty(100, 10) == 50


class TestAwardPoints:
    def test_award_exploit(self, db):
        user = User(username="scorer", email="s@e.com", hashed_password=get_password_hash("pass12345"))
        lab = Lab(slug="test-lab", name="Test", category="web", difficulty="beginner")
        db.add_all([user, lab])
        db.commit()

        progress = UserProgress(user_id=user.id, lab_id=lab.id)
        db.add(progress)
        db.commit()

        points = award_points(db, user, lab, progress, "exploit", 100, "payload")
        assert points == 100
        assert progress.exploited is True
        assert progress.exploit_score == 100

    def test_no_double_award(self, db):
        user = User(username="scorer2", email="s2@e.com", hashed_password=get_password_hash("pass12345"))
        lab = Lab(slug="test-lab2", name="Test2", category="web", difficulty="beginner")
        db.add_all([user, lab])
        db.commit()

        progress = UserProgress(user_id=user.id, lab_id=lab.id, exploited=True, exploit_score=100)
        db.add(progress)
        db.commit()

        points = award_points(db, user, lab, progress, "exploit", 100, "payload")
        assert points == 0

    def test_award_updates_level(self, db):
        user = User(username="leveler", email="l@e.com", hashed_password=get_password_hash("pass12345"))
        lab = Lab(slug="test-lab3", name="Test3", category="web", difficulty="beginner", points_exploit=300)
        db.add_all([user, lab])
        db.commit()

        progress = UserProgress(user_id=user.id, lab_id=lab.id)
        db.add(progress)
        db.commit()

        award_points(db, user, lab, progress, "exploit", 300, "payload")
        assert user.score == 300
        assert user.level == "Packet Sniffer"


class TestLeaderboard:
    def test_leaderboard_endpoint(self, auth_client, db, test_user):
        resp = auth_client.get("/api/scoring/leaderboard")
        assert resp.status_code == 200
        data = resp.json()
        assert isinstance(data, list)

    def test_stats_endpoint(self, auth_client):
        resp = auth_client.get("/api/scoring/me/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert "score" in data
        assert "level" in data
        assert "total_labs" in data
