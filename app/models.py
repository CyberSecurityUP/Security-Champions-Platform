"""Database models for OpenSecurityChampions."""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Boolean, Float, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from app.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(120), unique=True, nullable=False)
    hashed_password = Column(String(128), nullable=False)
    role = Column(String(20), default="user")
    score = Column(Integer, default=0)
    level = Column(String(50), default="Script Kiddie")
    created_at = Column(DateTime, default=datetime.utcnow)

    progress = relationship("UserProgress", back_populates="user")
    submissions = relationship("Submission", back_populates="user")


class Lab(Base):
    __tablename__ = "labs"

    id = Column(Integer, primary_key=True, index=True)
    slug = Column(String(100), unique=True, nullable=False, index=True)
    name = Column(String(200), nullable=False)
    category = Column(String(50), nullable=False)
    difficulty = Column(String(20), nullable=False)
    points_exploit = Column(Integer, default=100)
    points_remediate = Column(Integer, default=200)
    is_enabled = Column(Boolean, default=True)
    order = Column(Integer, default=0)

    progress = relationship("UserProgress", back_populates="lab")


class UserProgress(Base):
    __tablename__ = "user_progress"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    lab_id = Column(Integer, ForeignKey("labs.id"), nullable=False)
    exploited = Column(Boolean, default=False)
    remediated = Column(Boolean, default=False)
    exploit_score = Column(Integer, default=0)
    remediate_score = Column(Integer, default=0)
    attempts = Column(Integer, default=0)

    user = relationship("User", back_populates="progress")
    lab = relationship("Lab", back_populates="progress")


class Submission(Base):
    __tablename__ = "submissions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    lab_id = Column(Integer, ForeignKey("labs.id"), nullable=False)
    submission_type = Column(String(20), nullable=False)  # "exploit" or "remediate"
    code_submitted = Column(Text, default="")
    is_correct = Column(Boolean, default=False)
    score = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="submissions")
