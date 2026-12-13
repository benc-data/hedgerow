"""psycopg 3 and SQLAlchemy through the fieldveil proxy. Prints OK on success."""
import os
import sys
import uuid

import psycopg
from psycopg import errors
from sqlalchemy import String, create_engine, select, update, delete
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

URL = os.environ["PG_URL"]  # postgresql://user:pass@host:port/db through the proxy
tag = uuid.uuid4().hex[:8]


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String)
    ssn: Mapped[str | None] = mapped_column(String)
    full_name: Mapped[str | None] = mapped_column(String)
    plan: Mapped[str] = mapped_column(String, default="free")


def check(cond, msg):
    if not cond:
        print("FAIL:", msg)
        sys.exit(1)


def sqlalchemy_checks():
    engine = create_engine(URL.replace("postgresql://", "postgresql+psycopg://"))
    with Session(engine) as s:
        u = User(email=f"Ada.{tag}@Example.com", ssn="123-45-6789", full_name="Ada Lovelace")
        s.add(u)
        s.commit()
        uid = u.id
    with Session(engine) as s:
        got = s.scalars(select(User).where(User.email == f"ada.{tag}@example.com")).one()
        check(got.id == uid and got.full_name == "Ada Lovelace" and got.ssn == "123-45-6789", "sqlalchemy lookup")
        got.full_name = "Ada King"
        s.commit()
    with Session(engine) as s:
        s.execute(update(User).where(User.email == f"Ada.{tag}@Example.com").values(plan="pro"))
        s.commit()
        got = s.scalars(select(User).where(User.email.in_([f"ada.{tag}@example.com", "nobody@x.org"]))).all()
        check(len(got) == 1 and got[0].full_name == "Ada King" and got[0].plan == "pro", "sqlalchemy update/in")
        # Repeat a query enough times for psycopg to prepare it server-side.
        for _ in range(8):
            check(s.scalars(select(User.id).where(User.email == f"ada.{tag}@example.com")).one() == uid, "prepared lookup")
        try:
            s.execute(select(User).order_by(User.email)).all()
            check(False, "order by protected column should fail")
        except Exception as e:  # noqa: BLE001
            check(getattr(getattr(e, "orig", None), "sqlstate", None) == "0A000" and "public.users.email" in str(e), "rejection")
            s.rollback()
        check(s.scalar(select(User.id).where(User.id == uid)) == uid, "session usable after rejection")
        s.execute(delete(User).where(User.email == f"ada.{tag}@example.com"))
        s.commit()
        check(s.scalars(select(User).where(User.email == f"ada.{tag}@example.com")).first() is None, "delete")


def psycopg_checks():
    with psycopg.connect(URL, prepare_threshold=0) as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO users (email, full_name) VALUES (%s, %s) RETURNING id, email", (f"grace.{tag}@example.com", "Grace Hopper"))
            uid, email = cur.fetchone()
            check(email == f"grace.{tag}@example.com", "psycopg returning")
            cur.execute("SELECT * FROM users WHERE email = %s", (f"GRACE.{tag}@example.com",))
            cols = [d.name for d in cur.description]
            row = cur.fetchone()
            check("email__bidx" not in cols and row[cols.index("full_name")] == "Grace Hopper", "psycopg select *")
            conn.commit()
            try:
                cur.execute("SELECT id FROM users WHERE email LIKE %s", ("g%",))
                check(False, "LIKE should fail")
            except errors.FeatureNotSupported as e:
                check("public.users.email" in str(e), "rejection names the column")
        conn.rollback()
        # Pipeline mode sends several statements before any Sync.
        with conn.pipeline():
            with conn.cursor() as cur:
                cur.execute("SELECT full_name FROM users WHERE email = %s", (f"grace.{tag}@example.com",))
                cur.execute("SELECT count(*) FROM users WHERE email IN (%s, %s)", (f"grace.{tag}@example.com", "x@y.z"))
                check(cur.fetchone()[0] == 1, "pipeline")
        with conn.cursor(binary=True) as cur:
            cur.execute("SELECT full_name FROM users WHERE email = %s", (f"grace.{tag}@example.com",))
            check(cur.fetchone()[0] == "Grace Hopper", "binary results")
        conn.commit()


if __name__ == "__main__":
    sqlalchemy_checks()
    psycopg_checks()
    print("OK")
