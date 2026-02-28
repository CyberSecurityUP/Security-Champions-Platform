"""OpenSecurityChampions - Main application."""
import os
import sys

# Ensure project root is in path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, Request, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from sqlalchemy import func
from collections import defaultdict

import config
from app.database import get_db, init_db
from app.models import User, Lab, UserProgress, Submission
from app.auth.routes import router as auth_router
from app.auth.utils import get_current_user, get_current_user_optional, get_admin_user, get_password_hash
from app.labs.routes import router as labs_router
from app.labs.engine import load_lab_definition, seed_labs
from app.scoring.engine import router as scoring_router

app = FastAPI(title="OpenSecurityChampions", version="1.0.0")

# Static files and templates
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))

# Include routers
app.include_router(auth_router)
app.include_router(labs_router)
app.include_router(scoring_router)


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

def _seed_admin():
    """Create default admin user if not exists."""
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.username == config.DEFAULT_ADMIN_USERNAME).first():
            admin = User(
                username=config.DEFAULT_ADMIN_USERNAME,
                email=config.DEFAULT_ADMIN_EMAIL,
                hashed_password=get_password_hash(config.DEFAULT_ADMIN_PASSWORD),
                role="admin",
            )
            db.add(admin)
            db.commit()
    finally:
        db.close()


@app.on_event("startup")
async def startup():
    init_db()
    seed_labs()
    _seed_admin()


# ---------------------------------------------------------------------------
# Web Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def home(request: Request, user=Depends(get_current_user_optional)):
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse("index.html", {"request": request, "user": None})


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, user=Depends(get_current_user_optional)):
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request, "user": None})


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request, user=Depends(get_current_user_optional)):
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse("register.html", {"request": request, "user": None})


@app.get("/logout")
async def logout_page():
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie("access_token")
    return response


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    labs = db.query(Lab).filter(Lab.is_enabled == True).order_by(Lab.category, Lab.order).all()
    progress_list = db.query(UserProgress).filter(UserProgress.user_id == user.id).all()

    progress_map = {}
    for p in progress_list:
        lab = db.query(Lab).filter(Lab.id == p.lab_id).first()
        if lab:
            progress_map[lab.slug] = {"exploited": p.exploited, "remediated": p.remediated}

    labs_by_category = defaultdict(list)
    for lab in labs:
        labs_by_category[lab.category].append(lab)

    completed_count = sum(1 for p in progress_list if p.remediated)

    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "labs_by_category": dict(labs_by_category),
        "progress_map": progress_map,
        "total_labs": len(labs),
        "completed_count": completed_count,
    })


@app.get("/lab/{lab_slug}", response_class=HTMLResponse)
async def lab_page(request: Request, lab_slug: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    lab_db = db.query(Lab).filter(Lab.slug == lab_slug).first()
    if not lab_db:
        return RedirectResponse(url="/dashboard", status_code=302)

    lab_def = load_lab_definition(lab_slug)
    if not lab_def:
        return RedirectResponse(url="/dashboard", status_code=302)

    progress = db.query(UserProgress).filter(
        UserProgress.user_id == user.id,
        UserProgress.lab_id == lab_db.id,
    ).first()

    return templates.TemplateResponse("lab.html", {
        "request": request,
        "user": user,
        "lab": lab_def,
        "lab_db": lab_db,
        "progress": progress,
    })


@app.get("/leaderboard", response_class=HTMLResponse)
async def leaderboard_page(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    users = db.query(User).filter(User.role != "admin").order_by(User.score.desc()).limit(50).all()
    leaderboard = []
    for rank, u in enumerate(users, 1):
        completed = db.query(UserProgress).filter(
            UserProgress.user_id == u.id,
            UserProgress.remediated == True,
        ).count()
        leaderboard.append({
            "rank": rank,
            "username": u.username,
            "score": u.score,
            "level": u.level,
            "labs_completed": completed,
            "is_current": u.id == user.id,
        })
    return templates.TemplateResponse("leaderboard.html", {
        "request": request,
        "user": user,
        "leaderboard": leaderboard,
    })


@app.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    progress_list = (
        db.query(UserProgress, Lab)
        .join(Lab, UserProgress.lab_id == Lab.id)
        .filter(UserProgress.user_id == user.id)
        .all()
    )
    rank = db.query(User).filter(User.role != "admin", User.score > user.score).count() + 1

    # Find next level
    levels = list(config.LEVELS.items())
    next_level_name = ""
    next_level_min = 0
    current_level_max = 0
    for i, (name, (min_s, max_s)) in enumerate(levels):
        if name == user.level:
            current_level_max = max_s
            if i + 1 < len(levels):
                next_level_name, (next_level_min, _) = levels[i + 1]
            break

    return templates.TemplateResponse("profile.html", {
        "request": request,
        "user": user,
        "progress_list": progress_list,
        "rank": rank,
        "next_level_name": next_level_name,
        "next_level_min": next_level_min,
        "current_level_max": current_level_max if current_level_max != float("inf") else 9999,
    })


@app.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request, user: User = Depends(get_admin_user), db: Session = Depends(get_db)):
    total_users = db.query(User).count()
    total_labs = db.query(Lab).count()
    total_submissions = db.query(Submission).count()
    users = db.query(User).order_by(User.created_at.desc()).all()
    submissions = (
        db.query(Submission, User, Lab)
        .join(User, Submission.user_id == User.id)
        .join(Lab, Submission.lab_id == Lab.id)
        .order_by(Submission.created_at.desc())
        .limit(50)
        .all()
    )

    return templates.TemplateResponse("admin.html", {
        "request": request,
        "user": user,
        "total_users": total_users,
        "total_labs": total_labs,
        "total_submissions": total_submissions,
        "users": users,
        "submissions": submissions,
    })
