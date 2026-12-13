"""pymongo through the hedgerow proxy. Prints OK on success."""
import os
import sys

from pymongo import MongoClient
from pymongo.errors import OperationFailure

URL = os.environ["MONGO_URL"]
DB = os.environ["MONGO_DB"]


def check(cond, msg):
    if not cond:
        print("FAIL:", msg)
        sys.exit(1)


c = MongoClient(URL, directConnection=True)
coll = c[DB]["customers"]
before = sum(1 for _ in coll.find({}))
coll.insert_one({"email": "Py.User@Example.com", "address": {"street": "9 Py Rd", "city": "X"}})
coll.insert_many([{"email": f"py{i}@example.com", "n": i} for i in range(50)])
d = coll.find_one({"email": "py.user@example.com"})
check(d and d["email"] == "Py.User@Example.com" and d["address"]["street"] == "9 Py Rd", f"find_one: {d}")
check("email__bidx" not in d, "blind index leaked to client")
docs = list(coll.find({"email": {"$in": ["py1@example.com", "py2@example.com"]}}))
check(len(docs) == 2, f"$in returned {len(docs)}")
check(sum(1 for _ in coll.find({}, batch_size=7)) == before + 51, "getMore iteration")
r = coll.update_one({"email": "py3@example.com"}, {"$set": {"email": "py3b@example.com"}})
check(r.modified_count == 1, "update_one")
check(coll.find_one({"email": "py3b@example.com"}) is not None, "lookup after update")
d = coll.find_one_and_update({"email": "py4@example.com"}, {"$set": {"n": 400}}, return_document=True)
check(d["email"] == "py4@example.com" and d["n"] == 400, f"find_one_and_update: {d}")
check(coll.delete_one({"email": "py5@example.com"}).deleted_count == 1, "delete_one")
try:
    coll.find_one({"email": {"$regex": "^py"}})
    check(False, "regex not rejected")
except OperationFailure as e:
    check(e.code == 2 and "hedgerow" in str(e), f"wrong error: {e}")
check(coll.find_one({"email": "py6@example.com"}) is not None, "session unusable after error")
print("OK")
