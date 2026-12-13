// node mongodb driver through the hedgerow proxy. Prints OK on success.
import { MongoClient } from "mongodb";

const c = new MongoClient(process.env.MONGO_URL, { directConnection: true });
const fail = (m) => { console.log("FAIL:", m); process.exit(1); };
await c.connect();
const coll = c.db(process.env.MONGO_DB).collection("customers");
const before = (await coll.find({}).toArray()).length;
await coll.insertOne({ email: "Node.User@Example.com", address: { street: "3 Node Ln" } });
await coll.insertMany(Array.from({ length: 40 }, (_, i) => ({ email: `node${i}@example.com`, n: i })));
let d = await coll.findOne({ email: "node.user@example.com" });
if (!d || d.email !== "Node.User@Example.com" || d.address.street !== "3 Node Ln" || "email__bidx" in d) fail(JSON.stringify(d));
if ((await coll.find({}, { batchSize: 5 }).toArray()).length !== before + 41) fail("getMore");
if ((await coll.updateOne({ email: "node1@example.com" }, { $set: { n: 100 } })).modifiedCount !== 1) fail("updateOne");
d = await coll.findOneAndUpdate({ email: "node2@example.com" }, { $set: { n: 200 } }, { returnDocument: "after" });
if (!d || d.email !== "node2@example.com" || d.n !== 200) fail("findOneAndUpdate " + JSON.stringify(d));
if ((await coll.deleteOne({ email: "node3@example.com" })).deletedCount !== 1) fail("deleteOne");
try {
  await coll.find({}).sort({ email: 1 }).toArray();
  fail("sort not rejected");
} catch (e) {
  if (e.code !== 2 || !String(e.message).includes("hedgerow")) fail("wrong error " + e);
}
if (!(await coll.findOne({ email: "node4@example.com" }))) fail("session unusable after error");
await c.close();
console.log("OK");
