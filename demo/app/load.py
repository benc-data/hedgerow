"""Keep creating and reading users until /tmp/stop-load exists.

Talks to PostgreSQL and MongoDB through LOAD_DATABASE_URL and LOAD_MONGO_URL
(the proxy during the demo's backfill step), so the backfill runs alongside
live traffic.
"""
import os
import random
import time

from pymongo import MongoClient
from sqlalchemy import create_engine, text

engine = create_engine(os.environ["LOAD_DATABASE_URL"], pool_pre_ping=True)
customers = MongoClient(os.environ["LOAD_MONGO_URL"]).get_default_database()["customers"]
created = reads = errors = 0
while not os.path.exists("/tmp/stop-load"):
    n = random.randrange(10**9)
    email = f"load{n}@example.net"
    try:
        with engine.begin() as c:
            uid = c.execute(text("INSERT INTO users (email, full_name, ssn) VALUES (:e, 'Load Tester', '123-45-6789') RETURNING id"),
                            {"e": email}).scalar_one()
        customers.insert_one({"_id": uid, "email": email, "full_name": "Load Tester",
                              "address": {"street": f"{n % 999} Load St", "city": "Loadville"}})
        created += 1
        with engine.connect() as c:
            assert c.execute(text("SELECT id FROM users WHERE email = :e"), {"e": email.upper()}).scalar_one() == uid
            c.execute(text("SELECT full_name FROM users WHERE id = :i"), {"i": random.randint(1, 1000)}).all()
        assert customers.find_one({"email": email})["_id"] == uid
        reads += 3
    except Exception as e:  # noqa: BLE001 - keep going, count failures
        errors += 1
        print("load error:", type(e).__name__, flush=True)
    time.sleep(0.02)
with open("/tmp/load-result", "w") as f:
    f.write(f"created={created} reads={reads} errors={errors}\n")
