"""Seed N users directly into PostgreSQL and MongoDB (run before the proxy)."""
import os
import sys

from pymongo import MongoClient
from sqlalchemy import create_engine, text

n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
# Combinations of well-known computer scientists; emails on example.com.
# SSN-shaped values use area 900, which the SSA never issues.
first = ["Ada", "Grace", "Alan", "Katherine", "Linus", "Margaret", "Dennis", "Barbara", "Ken", "Frances"]
last = ["Lovelace", "Hopper", "Turing", "Johnson", "Torvalds", "Hamilton", "Ritchie", "Liskov", "Thompson", "Allen"]
rows = []
for i in range(1, n + 1):
    f, l = first[i % 10], last[(i // 10) % 10]
    rows.append({"email": f"{f}.{l}{i}@example.com".lower(), "full_name": f"{f} {l}",
                 "ssn": f"900-{i % 100:02d}-{i % 10000:04d}", "street": f"{i} Hedgerow Lane", "city": "Springfield"})

engine = create_engine(os.environ["DATABASE_URL"])
with engine.begin() as c:
    ids = [c.execute(text("INSERT INTO users (email, full_name, ssn) VALUES (:email, :full_name, :ssn) RETURNING id"), r).scalar_one()
           for r in rows]
docs = [{"_id": uid, "email": r["email"], "full_name": r["full_name"], "address": {"street": r["street"], "city": r["city"]}}
        for uid, r in zip(ids, rows)]
MongoClient(os.environ["MONGO_URL"]).get_default_database()["customers"].insert_many(docs)
print(f"seeded {n} users")
