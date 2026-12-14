// Demo users for the app database. Passwords equal user names: demo only.
const app = db.getSiblingDB("app");
app.createUser({ user: "app_rw", pwd: "app_rw", roles: [{ role: "readWrite", db: "app" }] });
app.createUser({ user: "analytics", pwd: "analytics", roles: [{ role: "read", db: "app" }] });
app.customers.createIndex({ email: 1 }, { unique: true, name: "email_unique" });
