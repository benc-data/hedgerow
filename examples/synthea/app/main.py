"""Clinic front desk: a deliberately ordinary web app over the Synthea schema.

Find a patient (SSN, driver's licence or last name), open their chart, register
a patient and update an address. It knows nothing about Hedgerow: switching
DATABASE_URL between PostgreSQL and the proxy is the only difference.
"""
import os
import re
import time
import uuid
from datetime import date

import psycopg
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

DSN = os.environ["DATABASE_URL"]
pool = ConnectionPool(DSN, min_size=2, max_size=8, kwargs={"row_factory": dict_row}, open=False)
app = FastAPI(title="Clinic front desk")
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))
SSN_RE = re.compile(r"^\d{3}-?\d{2}-?\d{4}$")
DL_RE = re.compile(r"^[Ss]\d{8}$")


@app.on_event("startup")
def _open() -> None:
    pool.open(wait=True)


@app.middleware("http")
async def timing(request: Request, call_next):
    t0 = time.perf_counter()
    resp = await call_next(request)
    resp.headers["Server-Timing"] = f"app;dur={(time.perf_counter() - t0) * 1000:.1f}"
    return resp


def q(sql: str, params=(), one: bool = False):
    with pool.connection() as conn:
        cur = conn.execute(sql, params)
        if cur.description is None:
            return None
        return cur.fetchone() if one else cur.fetchall()


def page(request: Request, name: str, status: int = 200, **ctx):
    return templates.TemplateResponse(request, name, {"backend": "proxy" if ":6432" in DSN else "direct", **ctx},
                                      status_code=status)


@app.get("/healthz")
def healthz():
    q("SELECT 1")
    return {"ok": True}


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    recent = q("""SELECT p.id, p.first, p.last, p.birthdate, p.city, max(e.start) AS last_visit
                  FROM patients p JOIN encounters e ON e.patient = p.id
                  GROUP BY p.id ORDER BY last_visit DESC LIMIT 20""")
    return page(request, "home.html", recent=recent)


@app.get("/search", response_class=HTMLResponse)
def search(request: Request, prefix: bool = False):
    term = request.query_params.get("q", "").strip()
    error, rows, kind = None, [], "last name"
    try:
        if SSN_RE.match(term):
            kind = "SSN"
            digits = re.sub(r"\D", "", term)
            rows = q("SELECT id, first, last, birthdate, city FROM patients WHERE ssn = %s",
                     (f"{digits[:3]}-{digits[3:5]}-{digits[5:]}",))
        elif DL_RE.match(term):
            kind = "driver's licence"
            rows = q("SELECT id, first, last, birthdate, city FROM patients WHERE drivers = %s", (term,))
        elif prefix:
            kind = "last name prefix"
            rows = q("SELECT id, first, last, birthdate, city FROM patients WHERE last ILIKE %s LIMIT 50",
                     (term + "%",))
        elif term:
            rows = q("SELECT id, first, last, birthdate, city FROM patients WHERE last = %s", (term,))
    except psycopg.Error as e:
        error = f"{e.sqlstate}: {e.diag.message_primary}"
    return page(request, "search.html", status=400 if error else 200, term=term, kind=kind, rows=rows,
                error=error, prefix=prefix)


@app.get("/patients/{pid}", response_class=HTMLResponse)
def chart(request: Request, pid: uuid.UUID, saved: bool = False):
    p = q("SELECT * FROM patients WHERE id = %s", (pid,), one=True)
    if p is None:
        return page(request, "search.html", status=404, term="", kind="", rows=[], error="No such patient",
                    prefix=False)
    conditions = q("""SELECT start, description FROM conditions
                      WHERE patient = %s AND stop IS NULL ORDER BY start DESC""", (pid,))
    meds = q("""SELECT start, description, dispenses FROM medications
                WHERE patient = %s AND stop IS NULL ORDER BY start DESC""", (pid,))
    visits = q("""SELECT e.start, e.encounterclass, e.description, pr.name AS provider, o.name AS organization,
                         e.total_claim_cost
                  FROM encounters e
                  LEFT JOIN providers pr ON pr.id = e.provider
                  LEFT JOIN organizations o ON o.id = e.organization
                  WHERE e.patient = %s ORDER BY e.start DESC LIMIT 10""", (pid,))
    vitals = q("""SELECT DISTINCT ON (code) code, description, value, units, date FROM observations
                  WHERE patient = %s AND type = 'numeric'
                    AND code IN ('8302-2','29463-7','39156-5','8480-6','8462-4','4548-4')
                  ORDER BY code, date DESC""", (pid,))
    return page(request, "chart.html", p=p, conditions=conditions, meds=meds, visits=visits, vitals=vitals,
                saved=saved)


@app.post("/patients/{pid}/address")
def update_address(pid: uuid.UUID, address: str = Form(...), city: str = Form(...), zip: str = Form(...)):
    q("UPDATE patients SET address = %s, city = %s, zip = %s WHERE id = %s", (address, city, zip, pid))
    return RedirectResponse(f"/patients/{pid}?saved=1", status_code=303)


@app.get("/register", response_class=HTMLResponse)
def register_form(request: Request):
    return page(request, "register.html", error=None, form={})


@app.post("/register", response_class=HTMLResponse)
def register(request: Request, first: str = Form(...), last: str = Form(...), ssn: str = Form(...),
             birthdate: date = Form(...), gender: str = Form(...), address: str = Form(...),
             city: str = Form(...), zip: str = Form(...), drivers: str = Form("")):
    pid = uuid.uuid4()
    try:
        q("""INSERT INTO patients (id, birthdate, ssn, drivers, first, last, gender, address, city, state, zip)
             VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'Massachusetts', %s)""",
          (pid, birthdate, ssn, drivers or None, first, last, gender, address, city, zip))
    except psycopg.Error as e:
        return page(request, "register.html", status=400, error=f"{e.sqlstate}: {e.diag.message_primary}",
                    form=dict(first=first, last=last, ssn=ssn, birthdate=birthdate, gender=gender,
                              address=address, city=city, zip=zip, drivers=drivers))
    return RedirectResponse(f"/patients/{pid}", status_code=303)
