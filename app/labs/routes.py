"""Lab API routes: list, detail, exploit, remediate."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional

from app.database import get_db
from app.models import User, Lab, UserProgress, Submission
from app.auth.utils import get_current_user
from app.labs.engine import load_lab_definition
from app.validation.engine import validate_exploit, validate_remediation
from app.scoring.engine import award_points, calculate_penalty

router = APIRouter(prefix="/api/labs", tags=["labs"])


class ExploitSubmission(BaseModel):
    payload: str
    context: Optional[dict] = None


class RemediationSubmission(BaseModel):
    code: str


@router.get("/")
def list_labs(category: Optional[str] = None, db: Session = Depends(get_db)):
    query = db.query(Lab).filter(Lab.is_enabled == True)
    if category:
        query = query.filter(Lab.category == category)
    labs = query.order_by(Lab.category, Lab.order).all()
    return [
        {
            "slug": lab.slug,
            "name": lab.name,
            "category": lab.category,
            "difficulty": lab.difficulty,
            "points_exploit": lab.points_exploit,
            "points_remediate": lab.points_remediate,
        }
        for lab in labs
    ]


@router.get("/{lab_slug}")
def get_lab(lab_slug: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    lab_db = db.query(Lab).filter(Lab.slug == lab_slug).first()
    if not lab_db:
        raise HTTPException(status_code=404, detail="Lab not found")

    lab_def = load_lab_definition(lab_slug)
    if not lab_def:
        raise HTTPException(status_code=404, detail="Lab definition not found")

    progress = db.query(UserProgress).filter(
        UserProgress.user_id == current_user.id,
        UserProgress.lab_id == lab_db.id,
    ).first()

    return {
        "slug": lab_db.slug,
        "name": lab_db.name,
        "category": lab_db.category,
        "difficulty": lab_db.difficulty,
        "points_exploit": lab_db.points_exploit,
        "points_remediate": lab_db.points_remediate,
        "description": lab_def.get("description", ""),
        "introduction": lab_def.get("introduction", ""),
        "attacker_goal": lab_def.get("attacker_goal", ""),
        "vulnerable_code": lab_def.get("vulnerable_code", ""),
        "vulnerable_ui": lab_def.get("vulnerable_ui", ""),
        "exploit_hints": lab_def.get("exploit_hints", []),
        "remediation_hints": lab_def.get("remediation_hints", []),
        "progress": {
            "exploited": progress.exploited if progress else False,
            "remediated": progress.remediated if progress else False,
            "exploit_score": progress.exploit_score if progress else 0,
            "remediate_score": progress.remediate_score if progress else 0,
            "attempts": progress.attempts if progress else 0,
        },
    }


@router.post("/{lab_slug}/exploit")
def submit_exploit(
    lab_slug: str,
    data: ExploitSubmission,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    lab_db = db.query(Lab).filter(Lab.slug == lab_slug).first()
    if not lab_db:
        raise HTTPException(status_code=404, detail="Lab not found")

    lab_def = load_lab_definition(lab_slug)
    if not lab_def:
        raise HTTPException(status_code=404, detail="Lab definition not found")

    progress = db.query(UserProgress).filter(
        UserProgress.user_id == current_user.id,
        UserProgress.lab_id == lab_db.id,
    ).first()

    if progress and progress.exploited:
        return {"success": True, "message": "Already exploited!", "points_awarded": 0, "hints": []}

    result = validate_exploit(lab_slug, data.payload, data.context, lab_def)

    if not progress:
        progress = UserProgress(user_id=current_user.id, lab_id=lab_db.id)
        db.add(progress)

    progress.attempts += 1

    points_awarded = 0
    if result["success"]:
        points = calculate_penalty(lab_db.points_exploit, progress.attempts)
        points_awarded = award_points(db, current_user, lab_db, progress, "exploit", points, data.payload)

    submission = Submission(
        user_id=current_user.id,
        lab_id=lab_db.id,
        submission_type="exploit",
        code_submitted=data.payload,
        is_correct=result["success"],
        score=points_awarded,
    )
    db.add(submission)
    db.commit()

    return {
        "success": result["success"],
        "message": result["message"],
        "points_awarded": points_awarded,
        "hints": result.get("hints", []),
    }


@router.post("/{lab_slug}/remediate")
def submit_remediation(
    lab_slug: str,
    data: RemediationSubmission,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    lab_db = db.query(Lab).filter(Lab.slug == lab_slug).first()
    if not lab_db:
        raise HTTPException(status_code=404, detail="Lab not found")

    lab_def = load_lab_definition(lab_slug)
    if not lab_def:
        raise HTTPException(status_code=404, detail="Lab definition not found")

    progress = db.query(UserProgress).filter(
        UserProgress.user_id == current_user.id,
        UserProgress.lab_id == lab_db.id,
    ).first()

    if not progress or not progress.exploited:
        raise HTTPException(status_code=400, detail="You must exploit the vulnerability first")

    if progress.remediated:
        return {"success": True, "message": "Already remediated!", "points_awarded": 0, "hints": []}

    result = validate_remediation(lab_slug, data.code, lab_def)

    points_awarded = 0
    if result["success"]:
        points_awarded = award_points(db, current_user, lab_db, progress, "remediate", lab_db.points_remediate, data.code)

    submission = Submission(
        user_id=current_user.id,
        lab_id=lab_db.id,
        submission_type="remediate",
        code_submitted=data.code,
        is_correct=result["success"],
        score=points_awarded,
    )
    db.add(submission)
    db.commit()

    return {
        "success": result["success"],
        "message": result["message"],
        "points_awarded": points_awarded,
        "hints": result.get("hints", []),
    }
