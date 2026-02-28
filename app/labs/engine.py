"""Lab engine: load YAML definitions and seed database."""
import os
import yaml
from typing import Dict, Any, Optional, List

from app.database import SessionLocal
from app.models import Lab

DEFINITIONS_DIR = os.path.join(os.path.dirname(__file__), "definitions")


def load_lab_definition(lab_slug: str) -> Optional[Dict[str, Any]]:
    """Load a single lab definition by slug."""
    for category in os.listdir(DEFINITIONS_DIR):
        cat_dir = os.path.join(DEFINITIONS_DIR, category)
        if not os.path.isdir(cat_dir):
            continue
        for filename in os.listdir(cat_dir):
            if not filename.endswith(".yaml"):
                continue
            filepath = os.path.join(cat_dir, filename)
            with open(filepath, "r") as f:
                lab_def = yaml.safe_load(f)
            if lab_def and lab_def.get("slug") == lab_slug:
                return lab_def
    return None


def get_all_lab_definitions() -> List[Dict[str, Any]]:
    """Load all lab definitions from YAML files."""
    labs = []
    for category in sorted(os.listdir(DEFINITIONS_DIR)):
        cat_dir = os.path.join(DEFINITIONS_DIR, category)
        if not os.path.isdir(cat_dir):
            continue
        for filename in sorted(os.listdir(cat_dir)):
            if not filename.endswith(".yaml"):
                continue
            filepath = os.path.join(cat_dir, filename)
            with open(filepath, "r") as f:
                lab_def = yaml.safe_load(f)
            if lab_def:
                labs.append(lab_def)
    return labs


def seed_labs():
    """Seed labs from YAML definitions into the database."""
    db = SessionLocal()
    try:
        lab_defs = get_all_lab_definitions()
        for lab_def in lab_defs:
            slug = lab_def["slug"]
            existing = db.query(Lab).filter(Lab.slug == slug).first()
            if existing:
                existing.name = lab_def["name"]
                existing.category = lab_def["category"]
                existing.difficulty = lab_def["difficulty"]
                existing.points_exploit = lab_def.get("points_exploit", 100)
                existing.points_remediate = lab_def.get("points_remediate", 200)
                existing.order = lab_def.get("order", 0)
            else:
                lab = Lab(
                    slug=slug,
                    name=lab_def["name"],
                    category=lab_def["category"],
                    difficulty=lab_def["difficulty"],
                    points_exploit=lab_def.get("points_exploit", 100),
                    points_remediate=lab_def.get("points_remediate", 200),
                    order=lab_def.get("order", 0),
                )
                db.add(lab)
        db.commit()
    finally:
        db.close()
