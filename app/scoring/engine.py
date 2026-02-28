"""Scoring engine: points, levels, penalties, leaderboard."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

import config
from app.database import get_db
from app.models import User, Lab, UserProgress
from app.auth.utils import get_current_user

router = APIRouter(prefix="/api/scoring", tags=["scoring"])


def calculate_level(score: int) -> str:
    """Determine level based on score."""
    for level_name, (min_score, max_score) in config.LEVELS.items():
        if min_score <= score <= max_score:
            return level_name
    return "Script Kiddie"


def calculate_penalty(base_points: int, attempts: int) -> int:
    """Apply penalty for multiple attempts: 10% per attempt after first, max 50%."""
    if attempts <= 1:
        return base_points
    penalty_pct = min((attempts - 1) * 10, 50)
    return max(int(base_points * (1 - penalty_pct / 100)), 0)


def update_user_score(db: Session, user: User):
    """Recalculate user's total score and level from all progress."""
    total = db.query(
        func.coalesce(func.sum(UserProgress.exploit_score + UserProgress.remediate_score), 0)
    ).filter(UserProgress.user_id == user.id).scalar()

    user.score = total
    user.level = calculate_level(total)
    db.commit()


def award_points(db: Session, user: User, lab, progress: UserProgress, submission_type: str, points: int, code: str) -> int:
    """Award points for exploit or remediation."""
    if submission_type == "exploit":
        if progress.exploited:
            return 0
        progress.exploited = True
        progress.exploit_score = points
    elif submission_type == "remediate":
        if progress.remediated:
            return 0
        progress.remediated = True
        progress.remediate_score = points

    db.commit()
    update_user_score(db, user)
    return points


# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------

@router.get("/leaderboard")
def get_leaderboard(limit: int = 50, db: Session = Depends(get_db)):
    users = (
        db.query(User)
        .filter(User.role != "admin")
        .order_by(User.score.desc())
        .limit(limit)
        .all()
    )
    result = []
    for rank, user in enumerate(users, 1):
        completed = db.query(UserProgress).filter(
            UserProgress.user_id == user.id,
            UserProgress.remediated == True,
        ).count()
        result.append({
            "rank": rank,
            "username": user.username,
            "score": user.score,
            "level": user.level,
            "labs_completed": completed,
        })
    return result


@router.get("/me/stats")
def get_my_stats(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    total_labs = db.query(Lab).filter(Lab.is_enabled == True).count()
    exploited = db.query(UserProgress).filter(
        UserProgress.user_id == current_user.id,
        UserProgress.exploited == True,
    ).count()
    completed = db.query(UserProgress).filter(
        UserProgress.user_id == current_user.id,
        UserProgress.remediated == True,
    ).count()
    rank = db.query(User).filter(
        User.role != "admin",
        User.score > current_user.score,
    ).count() + 1

    return {
        "score": current_user.score,
        "level": current_user.level,
        "rank": rank,
        "labs_exploited": exploited,
        "labs_completed": completed,
        "total_labs": total_labs,
    }
