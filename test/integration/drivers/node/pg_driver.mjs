// node-postgres through the fieldveil proxy. Prints OK on success.
import pg from "pg";

const tag = Math.random().toString(16).slice(2, 10);
const fail = (m) => { console.log("FAIL:", m); process.exit(1); };

const client = new pg.Client({ connectionString: process.env.PG_URL });
await client.connect();
const ins = await client.query("INSERT INTO users (email, ssn, full_name) VALUES ($1, $2, $3) RETURNING id, email",
  [`Linus.${tag}@Example.com`, "555-12-3456", "Linus T"]);
if (ins.rows[0].email !== `Linus.${tag}@Example.com`) fail("returning");
const id = ins.rows[0].id;

const named = { name: "by_email", text: "SELECT id, full_name, ssn FROM users WHERE email = $1", values: [`linus.${tag}@example.com`] };
for (let i = 0; i < 3; i++) {
  const r = await client.query(named);
  if (r.rows.length !== 1 || r.rows[0].id !== id || r.rows[0].full_name !== "Linus T") fail("named lookup");
}
const star = await client.query("SELECT * FROM users WHERE id = $1", [id]);
if (star.fields.some((f) => f.name.endsWith("__bidx"))) fail("select * exposes bidx");
if (star.rows[0].ssn !== "555-12-3456") fail("select * decrypt");
await client.query("UPDATE users SET full_name = $1 WHERE email = $2", ["Linus Torvalds", `linus.${tag}@example.com`]);
const upd = await client.query("SELECT full_name FROM users WHERE email IN ($1, $2)", [`linus.${tag}@example.com`, "none@x.org"]);
if (upd.rows[0].full_name !== "Linus Torvalds") fail("update");
try {
  await client.query("SELECT id FROM users ORDER BY email");
  fail("ORDER BY should fail");
} catch (e) {
  if (e.code !== "0A000" || !e.message.includes("public.users.email")) fail("rejection: " + e.message);
}
const ok = await client.query("SELECT 1 AS one");
if (ok.rows[0].one !== 1) fail("usable after rejection");
await client.query("DELETE FROM users WHERE email = $1", [`linus.${tag}@example.com`]);
await client.end();
console.log("OK");
