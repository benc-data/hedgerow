"""A small customer app used by the Hedgerow demo.

It knows nothing about Hedgerow: it talks to PostgreSQL through SQLAlchemy
and to MongoDB through pymongo, using DATABASE_URL and MONGO_URL. The demo
repoints those two variables at the proxy and nothing else changes.
"""
import os
from datetime import datetime

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from pymongo import MongoClient
from sqlalchemy import DateTime, String, create_engine, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String)
    ssn: Mapped[str | None] = mapped_column(String)
    full_name: Mapped[str | None] = mapped_column(String)
    plan: Mapped[str] = mapped_column(String, server_default="free")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
mongo = MongoClient(os.environ["MONGO_URL"])
customers = mongo.get_default_database()["customers"]
app = FastAPI(title="Hedgerow demo app")


class NewUser(BaseModel):
    email: str
    full_name: str
    ssn: str | None = None
    street: str | None = None
    city: str | None = None


def as_dict(u: User, c: dict | None) -> dict:
    out = {"id": u.id, "email": u.email, "ssn": u.ssn, "full_name": u.full_name, "plan": u.plan}
    if c:
        out["mongo"] = {"email": c.get("email"), "address": c.get("address")}
    return out


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/users", status_code=201)
def create_user(body: NewUser):
    with Session(engine) as s:
        u = User(email=body.email, full_name=body.full_name, ssn=body.ssn)
        s.add(u)
        s.commit()
        uid = u.id
    customers.insert_one({"_id": uid, "email": body.email, "full_name": body.full_name,
                          "address": {"street": body.street, "city": body.city}})
    return {"id": uid}


@app.get("/users/search")
def search(email: str):
    with Session(engine) as s:
        u = s.scalars(select(User).where(User.email == email)).first()
        if u is None:
            raise HTTPException(404, "no such user")
        return as_dict(u, customers.find_one({"email": email}))


@app.get("/users/{uid}")
def get_user(uid: int):
    with Session(engine) as s:
        u = s.get(User, uid)
        if u is None:
            raise HTTPException(404, "no such user")
        return as_dict(u, customers.find_one({"_id": uid}))
