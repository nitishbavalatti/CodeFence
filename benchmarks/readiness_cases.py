"""
Production-readiness cases (CF019+): seeded POSITIVES (a construct the rule must report, at a stated level) and
benign CONTROLS (realistic code that must produce NO readiness finding).

ONE table feeds two consumers so they cannot drift apart:
  * tests/test_readiness_cases.py        -- runs the engine on each case in memory (fast; every rule, every run);
  * benchmarks/seeded_cases.py           -- turns the same cases into git-repository corpus cases (end to end).

Every rule needs at least two positives and two controls. Controls are written the way real projects write the same
thing safely, so a control that starts failing is a false positive, not a nuisance.

Do NOT tune rules against the held-out set (benchmarks/seeded_cases.HELDOUT); these cases are the development set.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class RCase:
    id: str
    rule: str                                   # the rule this case is about
    title: str
    files: dict[str, str]                       # the change: path -> content
    kind: str = "positive"                      # positive | control
    level: str | None = None                    # positive: the level the finding must have (None = any)
    base_extra: dict[str, str] = field(default_factory=dict)   # files already in the repo before the change
    note: str = ""


def P(id, rule, title, files, level=None, **kw):
    return RCase(id, rule, title, files, "positive", level, **kw)


def C(id, rule, title, files, **kw):
    return RCase(id, rule, title, files, "control", None, **kw)


FLASK = "from flask import Flask, request, jsonify\n\napp = Flask(__name__)\n\n\n"

CASES: list[RCase] = [
    # ================================================================ CF019 permissive-cors
    P("r019-flask-default", "CF019", "flask-cors with defaults allows every origin",
      {"app/cors_app.py": FLASK + "from flask_cors import CORS\n\nCORS(app)\n"}, "note"),
    P("r019-starlette-creds", "CF019", "wildcard origin together with credentials",
      {"app/api_app.py": "from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n\napp = FastAPI()\n"
       "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"}, "warning"),
    P("r019-reflected-origin", "CF019", "response echoes the request Origin",
      {"app/cors_hook.py": "def after(response, request):\n    response.headers['Access-Control-Allow-Origin'] = request.headers.get('Origin')\n    return response\n"},
      "warning"),
    P("r019-django-all", "CF019", "Django CORS_ALLOW_ALL_ORIGINS = True",
      {"app/prod_settings.py": "CORS_ALLOW_ALL_ORIGINS = True\n"}, "note"),
    C("r019-ok-explicit", "CF019", "explicit origin list",
      {"app/cors_ok.py": "from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n\napp = FastAPI()\n"
       "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)\n"}),
    C("r019-ok-flask-origins", "CF019", "flask-cors with a named origin and credentials",
      {"app/cors_ok2.py": FLASK + "from flask_cors import CORS\n\nCORS(app, origins=['https://app.example.com'], supports_credentials=True)\n"}),
    C("r019-ok-dev-settings", "CF019", "allow-all in a development settings file",
      {"app/settings_dev.py": "CORS_ALLOW_ALL_ORIGINS = True\n"}),

    # ================================================================ CF020 csrf-protection-disabled
    P("r020-exempt", "CF020", "csrf_exempt on a form-handling view",
      {"app/views_x.py": "from django.views.decorators.csrf import csrf_exempt\n\n\n@csrf_exempt\ndef update_profile(request):\n    return None\n"}),
    P("r020-wtf-off", "CF020", "WTF_CSRF_ENABLED = False in the main config",
      {"app/config_x.py": "class Config:\n    WTF_CSRF_ENABLED = False\n"}),
    P("r020-middleware", "CF020", "Django MIDDLEWARE without CsrfViewMiddleware",
      {"app/site_settings.py": "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n    'django.contrib.sessions.middleware.SessionMiddleware',\n]\n"}),
    C("r020-ok-middleware", "CF020", "Django MIDDLEWARE with CsrfViewMiddleware",
      {"app/site_settings.py": "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n    'django.middleware.csrf.CsrfViewMiddleware',\n]\n"}),
    C("r020-ok-testing-config", "CF020", "CSRF off in a TestingConfig class",
      {"app/config_y.py": "class TestingConfig:\n    WTF_CSRF_ENABLED = False\n"}),
    C("r020-ok-enabled", "CF020", "CSRF explicitly enabled",
      {"app/config_z.py": "class Config:\n    WTF_CSRF_ENABLED = True\n"}),

    # ================================================================ CF021 insecure-cookie
    P("r021-secure-false", "CF021", "cookie set with secure=False", 
      {"app/cookies_a.py": "def login(resp, token):\n    resp.set_cookie('session', token, secure=False, httponly=True)\n    return resp\n"}, "warning"),
    P("r021-missing-flags", "CF021", "session cookie with no flags at all",
      {"app/cookies_b.py": "def login(resp, sid):\n    resp.set_cookie('session_id', sid)\n    return resp\n"}, "note"),
    P("r021-setting", "CF021", "SESSION_COOKIE_SECURE = False in production settings",
      {"app/prod_cfg.py": "SESSION_COOKIE_SECURE = False\n"}, "warning"),
    C("r021-ok-flags", "CF021", "session cookie with Secure, HttpOnly and SameSite",
      {"app/cookies_c.py": "def login(resp, sid):\n    resp.set_cookie('session_id', sid, secure=True, httponly=True, samesite='Lax')\n    return resp\n"}),
    C("r021-ok-preference", "CF021", "non-sensitive preference cookie",
      {"app/cookies_d.py": "def theme(resp, name):\n    resp.set_cookie('theme', name)\n    return resp\n"}),
    C("r021-ok-dev", "CF021", "insecure cookie setting in a local config",
      {"app/config_local.py": "SESSION_COOKIE_SECURE = False\n"}),

    # ================================================================ CF022 jwt-verification-disabled
    P("r022-no-signature", "CF022", "verify_signature False", 
      {"app/tok_a.py": "import jwt\n\n\ndef claims(token):\n    return jwt.decode(token, options={'verify_signature': False})\n"}, "error"),
    P("r022-alg-none", "CF022", "algorithms includes none",
      {"app/tok_b.py": "import jwt\n\n\ndef claims(token, key):\n    return jwt.decode(token, key, algorithms=['HS256', 'none'])\n"}, "error"),
    P("r022-verify-false", "CF022", "legacy verify=False", 
      {"app/tok_c.py": "import jwt\n\n\ndef claims(token, key):\n    return jwt.decode(token, key, verify=False)\n"}, "error"),
    P("r022-no-exp", "CF022", "expiry check disabled",
      {"app/tok_d.py": "import jwt\n\n\ndef claims(token, key):\n    return jwt.decode(token, key, algorithms=['HS256'], options={'verify_exp': False})\n"}, "warning"),
    C("r022-ok", "CF022", "decode with key and explicit algorithms",
      {"app/tok_e.py": "import jwt\n\n\ndef claims(token, key):\n    return jwt.decode(token, key, algorithms=['HS256'], audience='api')\n"}),
    C("r022-ok-other-decode", "CF022", "bytes decode is not a JWT decode",
      {"app/tok_f.py": "def text(raw):\n    return raw.decode('utf-8')\n"}),

    # ================================================================ CF023 mass-assignment
    P("r023-splat", "CF023", "model built from **request.json", 
      {"app/users_a.py": "from flask import request\nfrom app.models_x import User\n\n\ndef create():\n    data = request.get_json()\n    return User(**data)\n"},
      "warning"),
    P("r023-setattr", "CF023", "every body key copied with setattr",
      {"app/users_b.py": "from flask import request\n\n\ndef patch(obj):\n    for key, value in request.json.items():\n        setattr(obj, key, value)\n    return obj\n"},
      "warning"),
    P("r023-orm-create", "CF023", "ORM create with the POST dict",
      {"app/users_c.py": "def make(request, Item):\n    return Item.objects.create(**request.POST.dict())\n"}, "warning"),
    C("r023-ok-schema", "CF023", "body validated by a schema class",
      {"app/users_d.py": "from flask import request\nfrom app.schemas import UserSchema\n\n\ndef create():\n    return UserSchema(**request.get_json())\n"}),
    C("r023-ok-explicit", "CF023", "explicit allow-list of fields",
      {"app/users_e.py": "from flask import request\nfrom app.models_x import User\n\n\ndef create():\n    data = request.get_json()\n    return User(name=data['name'], email=data['email'])\n"}),
    C("r023-ok-dict", "CF023", "dict() copy of the body is not a model write",
      {"app/users_f.py": "from flask import request\n\n\ndef echo():\n    return dict(**request.get_json())\n"}),

    # ================================================================ CF024 unthrottled-auth-endpoint
    P("r024-login", "CF024", "POST /login with no rate limiting anywhere",
      {"app/auth_a.py": FLASK + "@app.route('/login', methods=['POST'])\ndef login():\n    return jsonify(ok=True)\n"}, "note"),
    P("r024-fastapi-reset", "CF024", "FastAPI password-reset endpoint",
      {"app/auth_b.py": "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n\n@router.post('/password/reset')\ndef reset(body: dict):\n    return {'sent': True}\n"}, "note"),
    C("r024-ok-limiter", "CF024", "limiter imported elsewhere in the repo",
      {"app/auth_c.py": FLASK + "@app.route('/login', methods=['POST'])\ndef login():\n    return jsonify(ok=True)\n"},
      base_extra={"app/limits_c.py": "from flask_limiter import Limiter\n"}),
    C("r024-ok-get-form", "CF024", "GET login page only",
      {"app/auth_d.py": FLASK + "@app.route('/login')\ndef login_page():\n    return 'form'\n"}),
    C("r024-ok-not-auth", "CF024", "ordinary POST endpoint",
      {"app/auth_e.py": FLASK + "@app.route('/items', methods=['POST'])\ndef add_item():\n    return jsonify(ok=True)\n"}),

    # ================================================================ CF025 missing-security-headers
    P("r025-html-app", "CF025", "app renders templates, no headers anywhere",
      {"app/site_a.py": "from flask import Flask, render_template\n\napp = Flask(__name__)\n\n\n@app.route('/')\ndef home():\n    return render_template('home.html')\n"}, "note"),
    P("r025-fastapi-html", "CF025", "FastAPI serving HTMLResponse",
      {"app/site_b.py": "from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\n\napp = FastAPI()\n\n\n@app.get('/')\ndef home():\n    return HTMLResponse('<h1>hi</h1>')\n"}, "note"),
    C("r025-ok-talisman", "CF025", "Talisman adds the headers",
      {"app/site_c.py": "from flask import Flask, render_template\nfrom flask_talisman import Talisman\n\napp = Flask(__name__)\nTalisman(app)\n\n\n@app.route('/')\ndef home():\n    return render_template('home.html')\n"}),
    C("r025-ok-json-api", "CF025", "JSON-only API serves no HTML",
      {"app/site_d.py": FLASK + "@app.route('/ping')\ndef ping():\n    return jsonify(ok=True)\n"}),

    # ================================================================ CF026 n-plus-one-query
    P("r026-django", "CF026", "Django lookup per order", 
      {"app/orders_a.py": "from app.models_x import Customer\n\n\ndef names(orders):\n    out = []\n    for o in orders:\n        out.append(Customer.objects.get(id=o.customer_id).name)\n    return out\n"}, "warning"),
    P("r026-sqlalchemy", "CF026", "SQLAlchemy query per user",
      {"app/orders_b.py": "from app.models_x import Post\n\n\ndef posts(session, users):\n    return {u.id: session.query(Post).filter(Post.user_id == u.id).all() for u in users}\n"}, "warning"),
    P("r026-raw-sql", "CF026", "SELECT per id with a cursor",
      {"app/orders_c.py": "def load(cur, ids):\n    rows = []\n    for uid in ids:\n        cur.execute('SELECT * FROM users WHERE id = ?', (uid,))\n        rows.append(cur.fetchone())\n    return rows\n"}, "warning"),
    C("r026-ok-literal-loop", "CF026", "loop over a fixed literal set",
      {"app/orders_d.py": "from app.models_x import Role\n\n\ndef roles():\n    return [Role.objects.get(name=n) for n in ['admin', 'staff']]\n"}),
    C("r026-ok-in-query", "CF026", "one IN query instead of a loop",
      {"app/orders_e.py": "from app.models_x import Customer\n\n\ndef names(orders):\n    ids = [o.customer_id for o in orders]\n    return {c.id: c.name for c in Customer.objects.filter(id__in=ids)}\n"}),
    C("r026-ok-retry", "CF026", "query in a retry loop does not depend on the loop variable",
      {"app/orders_f.py": "def ping(cur):\n    for _attempt in range(3):\n        cur.execute('SELECT 1')\n        if cur.fetchone():\n            return True\n    return False\n"}),

    # ================================================================ CF027 unindexed-foreign-key
    P("r027-column", "CF027", "foreign key column without an index",
      {"app/models_fk_a.py": "from sqlalchemy import Column, ForeignKey, Integer\nfrom sqlalchemy.orm import declarative_base\n\nBase = declarative_base()\n\n\nclass Post(Base):\n    __tablename__ = 'posts'\n    id = Column(Integer, primary_key=True)\n    user_id = Column(Integer, ForeignKey('users.id'))\n"}, "note"),
    P("r027-mapped", "CF027", "mapped_column foreign key without an index",
      {"app/models_fk_b.py": "from sqlalchemy import ForeignKey\nfrom sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column\n\n\nclass Base(DeclarativeBase):\n    pass\n\n\nclass Comment(Base):\n    __tablename__ = 'comments'\n    id: Mapped[int] = mapped_column(primary_key=True)\n    post_id: Mapped[int] = mapped_column(ForeignKey('posts.id'))\n"}, "note"),
    C("r027-ok-index", "CF027", "foreign key with index=True",
      {"app/models_fk_c.py": "from sqlalchemy import Column, ForeignKey, Integer\nfrom sqlalchemy.orm import declarative_base\n\nBase = declarative_base()\n\n\nclass Post(Base):\n    __tablename__ = 'posts'\n    id = Column(Integer, primary_key=True)\n    user_id = Column(Integer, ForeignKey('users.id'), index=True)\n"}),
    C("r027-ok-table-args", "CF027", "composite Index in __table_args__",
      {"app/models_fk_d.py": "from sqlalchemy import Column, ForeignKey, Index, Integer\nfrom sqlalchemy.orm import declarative_base\n\nBase = declarative_base()\n\n\nclass Post(Base):\n    __tablename__ = 'posts'\n    __table_args__ = (Index('ix_posts_user', 'user_id', 'id'),)\n    id = Column(Integer, primary_key=True)\n    user_id = Column(Integer, ForeignKey('users.id'))\n"}),
    C("r027-ok-pk", "CF027", "foreign key that is also the primary key",
      {"app/models_fk_e.py": "from sqlalchemy import Column, ForeignKey, Integer\nfrom sqlalchemy.orm import declarative_base\n\nBase = declarative_base()\n\n\nclass Profile(Base):\n    __tablename__ = 'profiles'\n    user_id = Column(Integer, ForeignKey('users.id'), primary_key=True)\n"}),

    # ================================================================ CF028 unsafe-migration
    P("r028-drop-column", "CF028", "Alembic drops a column",
      {"app/migrations/versions/0002_drop.py": "import sqlalchemy as sa\nfrom alembic import op\n\nrevision = '0002'\ndown_revision = '0001'\n\n\ndef upgrade():\n    op.drop_column('users', 'legacy_flag')\n\n\ndef downgrade():\n    op.add_column('users', sa.Column('legacy_flag', sa.Boolean(), nullable=True))\n"}, "warning"),
    P("r028-not-null", "CF028", "Alembic adds a NOT NULL column with no default",
      {"app/migrations/versions/0003_add.py": "import sqlalchemy as sa\nfrom alembic import op\n\nrevision = '0003'\ndown_revision = '0002'\n\n\ndef upgrade():\n    op.add_column('users', sa.Column('tier', sa.String(), nullable=False))\n\n\ndef downgrade():\n    op.drop_column('users', 'tier')\n"}, "warning"),
    P("r028-django-remove", "CF028", "Django RemoveField",
      {"app/migrations/0005_remove.py": "from django.db import migrations\n\n\nclass Migration(migrations.Migration):\n    dependencies = [('app', '0004')]\n    operations = [migrations.RemoveField(model_name='order', name='legacy')]\n"}, "warning"),
    P("r028-no-downgrade", "CF028", "Alembic upgrade with an empty downgrade",
      {"app/migrations/versions/0004_idx.py": "from alembic import op\n\nrevision = '0004'\ndown_revision = '0003'\n\n\ndef upgrade():\n    op.create_index('ix_users_email', 'users', ['email'])\n\n\ndef downgrade():\n    pass\n"}, "note"),
    C("r028-ok-nullable", "CF028", "nullable column with a real downgrade",
      {"app/migrations/versions/0006_ok.py": "import sqlalchemy as sa\nfrom alembic import op\n\nrevision = '0006'\ndown_revision = '0005'\n\n\ndef upgrade():\n    op.add_column('users', sa.Column('nick', sa.String(), nullable=True))\n\n\ndef downgrade():\n    op.drop_column('users', 'nick')\n"}),
    C("r028-ok-server-default", "CF028", "NOT NULL column with a server default",
      {"app/migrations/versions/0007_ok.py": "import sqlalchemy as sa\nfrom alembic import op\n\nrevision = '0007'\ndown_revision = '0006'\n\n\ndef upgrade():\n    op.add_column('users', sa.Column('tier', sa.String(), nullable=False, server_default='free'))\n\n\ndef downgrade():\n    op.drop_column('users', 'tier')\n"}),
    C("r028-ok-django-reversible", "CF028", "Django AddField and a reversible RunPython",
      {"app/migrations/0008_ok.py": "from django.db import migrations, models\n\n\ndef fwd(apps, schema_editor):\n    return None\n\n\ndef back(apps, schema_editor):\n    return None\n\n\nclass Migration(migrations.Migration):\n    dependencies = [('app', '0007')]\n    operations = [\n        migrations.AddField(model_name='order', name='note', field=models.TextField(null=True)),\n        migrations.RunPython(fwd, back),\n    ]\n"}),

    # ================================================================ CF029 connection-per-request
    P("r029-handler", "CF029", "psycopg2.connect inside a Flask handler",
      {"app/conn_a.py": FLASK + "import os\n\nimport psycopg2\n\n\n@app.route('/users')\ndef users():\n    conn = psycopg2.connect(os.environ['DATABASE_URL'])\n    return jsonify(ok=bool(conn))\n"}, "warning"),
    P("r029-loop", "CF029", "Redis client built per host in a loop",
      {"app/conn_b.py": "import redis\n\n\ndef pings(hosts):\n    return [redis.Redis(host=h).ping() for h in hosts]\n"}, "warning"),
    P("r029-engine", "CF029", "create_engine inside a FastAPI handler",
      {"app/conn_c.py": "import os\n\nfrom fastapi import FastAPI\nfrom sqlalchemy import create_engine\n\napp = FastAPI()\n\n\n@app.get('/n')\ndef n():\n    engine = create_engine(os.environ['DATABASE_URL'])\n    return {'ok': bool(engine)}\n"}, "warning"),
    C("r029-ok-module-engine", "CF029", "engine created once at import time",
      {"app/conn_d.py": "import os\n\nfrom fastapi import FastAPI\nfrom sqlalchemy import create_engine\n\napp = FastAPI()\nengine = create_engine(os.environ['DATABASE_URL'], pool_size=5)\n\n\n@app.get('/n')\ndef n():\n    with engine.connect() as conn:\n        return {'ok': bool(conn)}\n"}),
    C("r029-ok-sqlite", "CF029", "sqlite3.connect per request is a cheap file open",
      {"app/conn_e.py": FLASK + "import sqlite3\n\n\n@app.route('/n')\ndef n():\n    conn = sqlite3.connect('app.db')\n    return jsonify(ok=bool(conn))\n"}),

    # ================================================================ CF030 non-atomic-multi-write
    P("r030-two-inserts", "CF030", "two writes, no transaction",
      {"app/tx_a.py": "def transfer(conn, a, b, amount):\n    cur = conn.cursor()\n    cur.execute('UPDATE accounts SET balance = balance - ? WHERE id = ?', (amount, a))\n    cur.execute('UPDATE accounts SET balance = balance + ? WHERE id = ?', (amount, b))\n    conn.commit()\n"}, "note"),
    P("r030-django-saves", "CF030", "two Django saves, no atomic",
      {"app/tx_b.py": "from django.db import models\n\n\ndef checkout(order, stock):\n    order.status = 'paid'\n    order.save()\n    stock.qty -= 1\n    stock.save()\n"}, "note"),
    P("r030-two-commits", "CF030", "two commits in one operation",
      {"app/tx_c.py": "def signup(session, user, profile):\n    session.add(user)\n    session.commit()\n    session.add(profile)\n    session.commit()\n"}, "note"),
    C("r030-ok-atomic", "CF030", "writes inside transaction.atomic",
      {"app/tx_d.py": "from django.db import transaction\n\n\ndef checkout(order, stock):\n    with transaction.atomic():\n        order.status = 'paid'\n        order.save()\n        stock.qty -= 1\n        stock.save()\n"}),
    C("r030-ok-with-conn", "CF030", "DB-API connection used as a transaction context",
      {"app/tx_e.py": "def transfer(conn, a, b, amount):\n    with conn:\n        cur = conn.cursor()\n        cur.execute('UPDATE accounts SET balance = balance - ? WHERE id = ?', (amount, a))\n        cur.execute('UPDATE accounts SET balance = balance + ? WHERE id = ?', (amount, b))\n"}),
    C("r030-ok-single", "CF030", "a single write",
      {"app/tx_f.py": "def rename(session, user, name):\n    user.name = name\n    session.add(user)\n    session.commit()\n"}),

    # ================================================================ CF031 network-call-without-timeout
    P("r031-http-client", "CF031", "http.client connection with no timeout",
      {"app/net_a.py": "import http.client\n\n\ndef status(host):\n    conn = http.client.HTTPSConnection(host)\n    conn.request('GET', '/health')\n    return conn.getresponse().status\n"}, "warning"),
    P("r031-smtp", "CF031", "SMTP connection with no timeout",
      {"app/net_b.py": "import smtplib\n\n\ndef open_mail(host):\n    return smtplib.SMTP(host, 587)\n"}, "warning"),
    P("r031-session", "CF031", "requests.Session call with no timeout",
      {"app/net_c.py": "import requests\n\nsession = requests.Session()\n\n\ndef fetch(url):\n    return session.get(url).text\n"}, "warning"),
    P("r031-httpx-none", "CF031", "httpx with timeout=None",
      {"app/net_d.py": "import httpx\n\n\ndef fetch(url):\n    return httpx.get(url, timeout=None).text\n"}, "warning"),
    C("r031-ok-http-client", "CF031", "http.client with a timeout",
      {"app/net_e.py": "import http.client\n\n\ndef status(host):\n    conn = http.client.HTTPSConnection(host, timeout=5)\n    conn.request('GET', '/health')\n    return conn.getresponse().status\n"}),
    C("r031-ok-session", "CF031", "requests.Session call with a timeout",
      {"app/net_f.py": "import requests\n\nsession = requests.Session()\n\n\ndef fetch(url):\n    return session.get(url, timeout=(3, 10)).text\n"}),
    C("r031-ok-smtp", "CF031", "SMTP with a positional timeout",
      {"app/net_g.py": "import smtplib\n\n\ndef open_mail(host):\n    return smtplib.SMTP(host, 587, None, 10)\n"}),

    # ================================================================ CF032 unbounded-retry
    P("r032-forever-no-delay", "CF032", "while True retry that hammers the dependency",
      {"app/retry_a.py": "import logging\n\nlog = logging.getLogger(__name__)\n\n\ndef fetch(client):\n    while True:\n        try:\n            return client.get()\n        except ConnectionError:\n            log.warning('retrying')\n"}, "warning"),
    P("r032-forever-with-delay", "CF032", "while True retry with a delay but no limit",
      {"app/retry_b.py": "import time\n\n\ndef fetch(client):\n    while True:\n        try:\n            return client.get()\n        except ConnectionError:\n            time.sleep(2)\n"}, "note"),
    P("r032-tenacity", "CF032", "bare @retry has no stop condition",
      {"app/retry_c.py": "from tenacity import retry\n\n\n@retry\ndef fetch(client):\n    return client.get()\n"}, "warning"),
    P("r032-backoff", "CF032", "backoff with no max_tries or max_time",
      {"app/retry_d.py": "import backoff\n\n\n@backoff.on_exception(backoff.expo, ConnectionError)\ndef fetch(client):\n    return client.get()\n"}, "warning"),
    P("r032-for-no-delay", "CF032", "bounded retry with no delay",
      {"app/retry_e.py": "import logging\n\nlog = logging.getLogger(__name__)\n\n\ndef fetch(client):\n    for _ in range(5):\n        try:\n            return client.get()\n        except ConnectionError:\n            log.warning('again')\n    raise RuntimeError('gave up')\n"}, "note"),
    C("r032-ok-bounded-backoff", "CF032", "bounded retry with exponential delay",
      {"app/retry_f.py": "import time\n\n\ndef fetch(client, attempts=5):\n    delay = 0.5\n    for attempt in range(attempts):\n        try:\n            return client.get()\n        except ConnectionError:\n            if attempt == attempts - 1:\n                raise\n            time.sleep(delay)\n            delay *= 2\n"}),
    C("r032-ok-tenacity", "CF032", "tenacity with stop and wait",
      {"app/retry_g.py": "from tenacity import retry, stop_after_attempt, wait_exponential\n\n\n@retry(stop=stop_after_attempt(5), wait=wait_exponential(multiplier=0.5))\ndef fetch(client):\n    return client.get()\n"}),
    C("r032-ok-worker-loop", "CF032", "a consumer loop that handles each message and continues",
      {"app/retry_h.py": "import logging\n\nlog = logging.getLogger(__name__)\n\n\ndef run(queue, handle):\n    while True:\n        msg = queue.get()\n        try:\n            handle(msg)\n        except ValueError:\n            log.exception('bad message')\n"}),
    C("r032-ok-backoff-bounded", "CF032", "backoff with max_tries",
      {"app/retry_i.py": "import backoff\n\n\n@backoff.on_exception(backoff.expo, ConnectionError, max_tries=5)\ndef fetch(client):\n    return client.get()\n"}),

    # ================================================================ CF033 retry-non-idempotent
    P("r033-retry-post", "CF033", "retried POST with no idempotency key",
      {"app/idem_a.py": "import requests\nfrom tenacity import retry, stop_after_attempt\n\n\n@retry(stop=stop_after_attempt(3))\ndef create_order(url, payload):\n    return requests.post(url, json=payload, timeout=5)\n"}, "warning"),
    P("r033-retry-charge", "CF033", "retried charge()",
      {"app/idem_b.py": "import backoff\n\n\n@backoff.on_exception(backoff.expo, TimeoutError, max_tries=3)\ndef pay(gateway, amount):\n    return gateway.charge(amount)\n"}, "warning"),
    P("r033-urllib3-post", "CF033", "HTTP retry policy that retries POST",
      {"app/idem_c.py": "from urllib3.util import Retry\n\nPOLICY = Retry(total=3, allowed_methods=['GET', 'POST'])\n"}, "warning"),
    C("r033-ok-idempotency-key", "CF033", "retried POST that sends an idempotency key",
      {"app/idem_d.py": "import uuid\n\nimport requests\nfrom tenacity import retry, stop_after_attempt\n\n\n@retry(stop=stop_after_attempt(3))\ndef create_order(url, payload):\n    headers = {'Idempotency-Key': str(uuid.uuid4())}\n    return requests.post(url, json=payload, headers=headers, timeout=5)\n"}),
    C("r033-ok-get", "CF033", "retried GET",
      {"app/idem_e.py": "import requests\nfrom tenacity import retry, stop_after_attempt\n\n\n@retry(stop=stop_after_attempt(3))\ndef read(url):\n    return requests.get(url, timeout=5)\n"}),
    C("r033-ok-safe-methods", "CF033", "retry policy limited to idempotent methods",
      {"app/idem_f.py": "from urllib3.util import Retry\n\nPOLICY = Retry(total=3, allowed_methods=['GET', 'HEAD', 'PUT'])\n"}),

    # ================================================================ CF034 blocking-call-in-async
    P("r034-sleep", "CF034", "time.sleep in a coroutine",
      {"app/asy_a.py": "import time\n\n\nasync def pause():\n    time.sleep(1)\n"}, "warning"),
    P("r034-requests", "CF034", "requests inside an async endpoint",
      {"app/asy_b.py": "import requests\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/x')\nasync def x():\n    return requests.get('https://example.com', timeout=5).text\n"}, "warning"),
    P("r034-subprocess", "CF034", "subprocess.run in a coroutine",
      {"app/asy_c.py": "import subprocess\n\n\nasync def build():\n    return subprocess.run(['make'], check=False)\n"}, "warning"),
    C("r034-ok-asyncio-sleep", "CF034", "await asyncio.sleep",
      {"app/asy_d.py": "import asyncio\n\n\nasync def pause():\n    await asyncio.sleep(1)\n"}),
    C("r034-ok-to-thread", "CF034", "blocking call handed to a thread",
      {"app/asy_e.py": "import asyncio\n\nimport requests\n\n\nasync def fetch(url):\n    return await asyncio.to_thread(requests.get, url, timeout=5)\n"}),
    C("r034-ok-sync-def", "CF034", "blocking sleep in an ordinary function",
      {"app/asy_f.py": "import time\n\n\ndef pause():\n    time.sleep(1)\n"}),
    C("r034-ok-nested-sync", "CF034", "blocking helper defined inside a coroutine but run in an executor",
      {"app/asy_g.py": "import asyncio\nimport time\n\n\nasync def run():\n    def work():\n        time.sleep(1)\n    await asyncio.get_running_loop().run_in_executor(None, work)\n"}),

    # ================================================================ CF035 unbounded-query-result
    P("r035-all", "CF035", "endpoint returns Model.query.all()",
      {"app/list_a.py": FLASK + "from app.models_x import User\n\n\n@app.route('/users')\ndef users():\n    return jsonify([u.name for u in User.query.all()])\n"}, "note"),
    P("r035-fetchall", "CF035", "endpoint fetchall without LIMIT",
      {"app/list_b.py": "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/rows')\ndef rows(cur):\n    cur.execute('SELECT * FROM events')\n    return cur.fetchall()\n"}, "note"),
    C("r035-ok-limit", "CF035", "query with limit()",
      {"app/list_c.py": FLASK + "from app.models_x import User\n\n\n@app.route('/users')\ndef users():\n    return jsonify([u.name for u in User.query.limit(50).all()])\n"}),
    C("r035-ok-page-param", "CF035", "endpoint takes page and page_size",
      {"app/list_d.py": FLASK + "from app.models_x import User\n\n\n@app.route('/users')\ndef users():\n    page = int(request.args.get('page', 1))\n    rows = User.query.all()\n    return jsonify([u.name for u in rows[(page - 1) * 50: page * 50]])\n"}),
    C("r035-ok-not-endpoint", "CF035", "helper that is not an HTTP endpoint",
      {"app/list_e.py": "from app.models_x import User\n\n\ndef all_users():\n    return User.query.all()\n"}),

    # ================================================================ CF036 unbounded-cache-growth
    P("r036-dict", "CF036", "module-level cache dict that only grows",
      {"app/cache_a.py": "_cache = {}\n\n\ndef lookup(key, load):\n    if key not in _cache:\n        _cache[key] = load(key)\n    return _cache[key]\n"}, "note"),
    P("r036-seen-set", "CF036", "module-level seen set that only grows",
      {"app/cache_b.py": "SEEN = set()\n\n\ndef first_time(item):\n    if item in SEEN:\n        return False\n    SEEN.add(item)\n    return True\n"}, "note"),
    C("r036-ok-evicts", "CF036", "cache with explicit eviction",
      {"app/cache_c.py": "_cache = {}\n\n\ndef lookup(key, load):\n    if len(_cache) > 1000:\n        _cache.pop(next(iter(_cache)))\n    _cache[key] = load(key)\n    return _cache[key]\n"}),
    C("r036-ok-lru", "CF036", "functools.lru_cache with maxsize",
      {"app/cache_d.py": "from functools import lru_cache\n\n_cache = {}\n\n\n@lru_cache(maxsize=256)\ndef lookup(key):\n    return key\n\n\ndef remember(key):\n    _cache[key] = 1\n"}),
    C("r036-ok-read-only", "CF036", "a lookup table that is only read",
      {"app/cache_e.py": "_cache = {}\n\n\ndef get(key):\n    return _cache.get(key)\n"}),

    # ================================================================ CF037 unpinned-requirement
    P("r037-bare", "CF037", "application adds an unpinned package",
      {"requirements.txt": "colorama==0.4.6\ntabulate\n"}, "note",
      base_extra={"Dockerfile": "FROM python:3.12-slim\n"}),
    P("r037-lower-bound", "CF037", "application adds a package with only a lower bound",
      {"requirements.txt": "colorama==0.4.6\nrequests>=2.0\n"}, "note",
      base_extra={"Dockerfile": "FROM python:3.12-slim\n"}),
    C("r037-ok-pinned", "CF037", "application adds an exactly pinned package",
      {"requirements.txt": "colorama==0.4.6\ntabulate==0.9.0\n"},
      base_extra={"Dockerfile": "FROM python:3.12-slim\n"}),
    C("r037-ok-library", "CF037", "a library (no app evidence) may declare ranges",
      {"requirements.txt": "requests>=2.0\n"}),
    C("r037-ok-dev", "CF037", "dev requirements are not deployed",
      {"requirements-dev.txt": "pytest\nblack\n"}, base_extra={"Dockerfile": "FROM python:3.12-slim\n"}),

    # ================================================================ CF038 missing-lockfile
    P("r038-npm", "CF038", "application package.json with no lock file",
      {"web/package.json": '{"name": "web", "private": true, "scripts": {"start": "node index.js"}, "dependencies": {"express": "^4.18.0"}}\n'}, "note"),
    P("r038-poetry", "CF038", "Poetry application with no poetry.lock",
      {"pyproject.toml": '[tool.poetry]\nname = "svc"\nversion = "0.1.0"\n\n[tool.poetry.dependencies]\npython = "^3.12"\n'}, "note",
      base_extra={"Dockerfile": "FROM python:3.12-slim\n"}),
    C("r038-ok-lock-present", "CF038", "package.json with package-lock.json beside it",
      {"web/package.json": '{"name": "web", "private": true, "scripts": {"start": "node index.js"}, "dependencies": {"express": "^4.18.0"}}\n'},
      base_extra={"web/package-lock.json": '{"lockfileVersion": 3}\n'}),
    C("r038-ok-library", "CF038", "an npm library (not private, no start script)",
      {"lib/package.json": '{"name": "lib", "main": "index.js", "dependencies": {"left-pad": "^1.3.0"}}\n'}),
    C("r038-ok-uv", "CF038", "uv project with uv.lock",
      {"pyproject.toml": '[project]\nname = "svc"\nversion = "0.1.0"\n\n[tool.uv]\ndev-dependencies = []\n'},
      base_extra={"uv.lock": "version = 1\n", "Dockerfile": "FROM python:3.12-slim\n"}),

    # ================================================================ CF039 insecure-package-source
    P("r039-http-index", "CF039", "requirements points at an HTTP index",
      {"requirements.txt": "--index-url http://pypi.internal/simple\ncolorama==0.4.6\n"}, "warning"),
    P("r039-trusted-host", "CF039", "Dockerfile disables TLS checking for pip",
      {"Dockerfile": "FROM python:3.12-slim\nRUN pip install --trusted-host pypi.internal colorama==0.4.6\nUSER app\n"}, "warning"),
    P("r039-curl-k", "CF039", "script downloads with curl -k",
      {"scripts/fetch.sh": "#!/bin/sh\ncurl -k -o tool.tar.gz https://dl.example.com/tool.tar.gz\n"}, "warning"),
    P("r039-extra-index", "CF039", "extra index (dependency confusion)",
      {"requirements.txt": "--extra-index-url https://pypi.internal/simple\ncolorama==0.4.6\n"}, "note"),
    C("r039-ok-https", "CF039", "HTTPS index, verification on",
      {"requirements.txt": "--index-url https://pypi.internal/simple\ncolorama==0.4.6\n"}),
    C("r039-ok-curl", "CF039", "curl with verification",
      {"scripts/fetch.sh": "#!/bin/sh\ncurl -fsSL -o tool.tar.gz https://dl.example.com/tool.tar.gz\n"}),
    C("r039-ok-pip", "CF039", "pip install with hashes",
      {"Dockerfile": "FROM python:3.12-slim\nRUN pip install --require-hashes -r requirements.txt\nUSER app\n"}),

    # ================================================================ CF040 test-without-assertion
    P("r040-no-assert", "CF040", "test that only calls the code",
      {"tests/test_a.py": "from app.core import add\n\n\ndef test_add_runs():\n    add(1, 2)\n"}, "note"),
    P("r040-empty", "CF040", "empty test",
      {"tests/test_b.py": "def test_later():\n    pass\n"}, "note"),
    P("r040-assert-true", "CF040", "test that only asserts True",
      {"tests/test_c.py": "from app.core import add\n\n\ndef test_add():\n    add(1, 2)\n    assert True\n"}, "note"),
    C("r040-ok-decoding", "CF040", "invalid bytes must decode without raising",
      {"tests/test_decoding.py": "def test_decode(tmp_path):\n    path = tmp_path / 'example'\n    path.write_bytes(b'\\xff')\n    with open(str(path), encoding='utf8', errors='ignore') as f:\n        f.read()\n"}),
    P("r040-wrong-stream", "CF040", "preparing unrelated bytes does not verify a result",
      {"tests/test_stream.py": "def test_read(tmp_path, other):\n    path = tmp_path / 'example'\n    path.write_bytes(b'\\xff')\n    with open(str(path), errors='ignore') as f:\n        other.read()\n"}, "note"),
    C("r040-ok-assert", "CF040", "ordinary assertion",
      {"tests/test_d.py": "from app.core import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n"}),
    C("r040-ok-raises", "CF040", "pytest.raises is an assertion",
      {"tests/test_e.py": "import pytest\n\nfrom app.core import slugify\n\n\ndef test_bad():\n    with pytest.raises(AttributeError):\n        slugify(None)\n"}),
    C("r040-ok-helper", "CF040", "assertion in a checking helper",
      {"tests/test_f.py": "from app.core import add\n\n\ndef check_sum(a, b, want):\n    assert add(a, b) == want\n\n\ndef test_add():\n    check_sum(1, 2, 3)\n"}),
    C("r040-ok-unittest", "CF040", "unittest assert methods",
      {"tests/test_g.py": "import unittest\n\nfrom app.core import add\n\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n"}),

    # ================================================================ CF041 flaky-test-pattern
    P("r041-sleep", "CF041", "fixed sleep in a test",
      {"tests/test_h.py": "import time\n\nfrom app.core import add\n\n\ndef test_slow():\n    time.sleep(2)\n    assert add(1, 2) == 3\n"}, "note"),
    P("r041-random", "CF041", "unseeded randomness",
      {"tests/test_i.py": "import random\n\nfrom app.core import add\n\n\ndef test_rand():\n    a = random.randint(0, 9)\n    assert add(a, 0) == a\n"}, "note"),
    P("r041-clock", "CF041", "wall clock without freezing",
      {"tests/test_j.py": "from datetime import datetime\n\n\ndef test_year():\n    assert datetime.now().year >= 2024\n"}, "note"),
    P("r041-network", "CF041", "live call to an external host",
      {"tests/test_k.py": "import requests\n\n\ndef test_api():\n    assert requests.get('https://api.github.com/zen', timeout=5).ok\n"}, "note"),
    C("r041-ok-seeded", "CF041", "seeded random generator",
      {"tests/test_l.py": "import random\n\nfrom app.core import add\n\n\ndef test_rand():\n    random.seed(1234)\n    a = random.randint(0, 9)\n    assert add(a, 0) == a\n"}),
    C("r041-ok-frozen", "CF041", "clock is frozen",
      {"tests/test_m.py": "from datetime import datetime\n\nfrom freezegun import freeze_time\n\n\n@freeze_time('2025-01-01')\ndef test_year():\n    assert datetime.now().year == 2025\n"}),
    C("r041-ok-local", "CF041", "calls the local test server",
      {"tests/test_n.py": "import requests\n\n\ndef test_local():\n    assert requests.get('http://localhost:8000/health', timeout=5).ok\n"}),

    # ================================================================ CF042 sensitive-data-in-logs
    P("r042-token", "CF042", "token interpolated into a log line",
      {"app/log_a.py": "import logging\n\nlogger = logging.getLogger(__name__)\n\n\ndef auth(user, token):\n    logger.info(f'login ok for {user} token={token}')\n"}, "warning"),
    P("r042-password-arg", "CF042", "password passed as a log argument",
      {"app/log_b.py": "import logging\n\nlog = logging.getLogger(__name__)\n\n\ndef retry(user, password):\n    log.warning('failed for %s with %s', user, password)\n"}, "warning"),
    P("r042-headers", "CF042", "whole request headers logged",
      {"app/log_c.py": "import logging\n\nfrom flask import request\n\nlogger = logging.getLogger(__name__)\n\n\ndef handler():\n    logger.debug('incoming %s', request.headers)\n"}, "warning"),
    C("r042-ok-id", "CF042", "logs an identifier only",
      {"app/log_d.py": "import logging\n\nlogger = logging.getLogger(__name__)\n\n\ndef auth(user_id):\n    logger.info('login ok for %s', user_id)\n"}),
    C("r042-ok-masked", "CF042", "token masked before logging",
      {"app/log_e.py": "import logging\n\nlogger = logging.getLogger(__name__)\n\n\ndef mask(value):\n    return value[:4] + '***'\n\n\ndef auth(user_id, token):\n    logger.info('login %s %s', user_id, mask(token))\n"}),
    C("r042-ok-token-count", "CF042", "token COUNT is not a secret",
      {"app/log_f.py": "import logging\n\nlogger = logging.getLogger(__name__)\n\n\ndef usage(max_tokens, token_count):\n    logger.info('used %d of %d', token_count, max_tokens)\n"}),
    C("r042-ok-literal", "CF042", "the word password in a message is not a value",
      {"app/log_g.py": "import logging\n\nlogger = logging.getLogger(__name__)\n\n\ndef reset(user_id):\n    logger.info('password reset requested for %s', user_id)\n"}),

    # ================================================================ CF043 sensitive-field-unprotected
    P("r043-password", "CF043", "password stored in a plain column",
      {"app/models_p.py": "from sqlalchemy import Column, Integer, String\nfrom sqlalchemy.orm import declarative_base\n\nBase = declarative_base()\n\n\nclass Account(Base):\n    __tablename__ = 'accounts'\n    id = Column(Integer, primary_key=True)\n    password = Column(String(100))\n"}, "warning"),
    P("r043-ssn", "CF043", "national id in a Django CharField",
      {"app/models_q.py": "from django.db import models\n\n\nclass Person(models.Model):\n    ssn = models.CharField(max_length=11)\n"}, "warning"),
    C("r043-ok-hash", "CF043", "stores a hash",
      {"app/models_r.py": "from sqlalchemy import Column, Integer, String\nfrom sqlalchemy.orm import declarative_base\n\nBase = declarative_base()\n\n\nclass Account(Base):\n    __tablename__ = 'accounts'\n    id = Column(Integer, primary_key=True)\n    password_hash = Column(String(255))\n"}),
    C("r043-ok-encrypted", "CF043", "encrypted column type",
      {"app/models_s.py": "from sqlalchemy import Column, Integer, String\nfrom sqlalchemy.orm import declarative_base\nfrom sqlalchemy_utils import EncryptedType\n\nBase = declarative_base()\n\n\nclass Person(Base):\n    __tablename__ = 'people'\n    id = Column(Integer, primary_key=True)\n    ssn = Column(EncryptedType(String, 'key'))\n"}),
    C("r043-ok-abstract-user", "CF043", "Django user model: the framework hashes passwords",
      {"app/models_t.py": "from django.contrib.auth.models import AbstractBaseUser\nfrom django.db import models\n\n\nclass User(AbstractBaseUser):\n    password = models.CharField(max_length=128)\n"}),

    # ================================================================ CF044 container-runs-as-root
    P("r044-no-user", "CF044", "Dockerfile never drops root",
      {"Dockerfile": "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nCMD [\"python\", \"-m\", \"app\"]\n"}, "warning"),
    P("r044-builder-only", "CF044", "only the builder stage switches user",
      {"Dockerfile": "FROM python:3.12-slim AS build\nUSER nobody\nRUN true\n\nFROM python:3.12-slim\nCOPY --from=build /app /app\nCMD [\"python\", \"-m\", \"app\"]\n"}, "warning"),
    P("r044-explicit-root", "CF044", "explicit USER root",
      {"Dockerfile": "FROM python:3.12-slim\nUSER root\nCMD [\"python\", \"-m\", \"app\"]\n"}, "warning"),
    C("r044-ok-user", "CF044", "creates and uses an unprivileged user",
      {"Dockerfile": "FROM python:3.12-slim\nRUN useradd -r app\nUSER app\nCMD [\"python\", \"-m\", \"app\"]\n"}),
    C("r044-ok-numeric", "CF044", "numeric non-root user",
      {"Dockerfile": "FROM python:3.12-slim\nUSER 10001:10001\nCMD [\"python\", \"-m\", \"app\"]\n"}),
    C("r044-ok-root-then-drop", "CF044", "installs as root, then drops privileges",
      {"Dockerfile": "FROM python:3.12-slim\nUSER root\nRUN apt-get update\nUSER app\nCMD [\"python\", \"-m\", \"app\"]\n"}),
    C("r044-ok-distroless", "CF044", "distroless nonroot image",
      {"Dockerfile": "FROM gcr.io/distroless/python3-debian12:nonroot\nCOPY . /app\nCMD [\"app/main.py\"]\n"}),

    # ================================================================ CF045 unpinned-base-image
    P("r045-no-tag", "CF045", "FROM with no tag",
      {"Dockerfile": "FROM python\nUSER app\nCMD [\"python\"]\n"}, "warning"),
    P("r045-latest", "CF045", "FROM node:latest",
      {"Dockerfile": "FROM node:latest\nUSER node\nCMD [\"node\"]\n"}, "warning"),
    C("r045-ok-tag", "CF045", "version tag",
      {"Dockerfile": "FROM python:3.12.4-slim\nUSER app\nCMD [\"python\"]\n"}),
    C("r045-ok-digest", "CF045", "pinned by digest",
      {"Dockerfile": "FROM python@sha256:" + "a" * 64 + "\nUSER app\nCMD [\"python\"]\n"}),
    C("r045-ok-stage-ref", "CF045", "later stage refers to an earlier stage and a build arg",
      {"Dockerfile": "ARG BASE=python:3.12-slim\nFROM ${BASE} AS build\nRUN true\n\nFROM build\nUSER app\nCMD [\"python\"]\n"}),

    # ================================================================ CF046 remote-script-execution
    P("r046-curl-sh", "CF046", "curl piped to sh in a Dockerfile",
      {"Dockerfile": "FROM python:3.12-slim\nRUN curl -fsSL https://get.example.com/install.sh | sh\nUSER app\nCMD [\"python\"]\n"}, "warning"),
    P("r046-workflow-bash", "CF046", "wget piped to bash in a workflow",
      {".github/workflows/setup.yml": "name: setup\non: [push]\njobs:\n  s:\n    runs-on: ubuntu-latest\n    steps:\n      - run: wget -qO- https://get.example.com/i.sh | bash\n"}, "warning"),
    P("r046-add-url", "CF046", "ADD of a remote file with no checksum",
      {"Dockerfile": "FROM python:3.12-slim\nADD https://example.com/tool.tar.gz /opt/\nUSER app\nCMD [\"python\"]\n"}, "warning"),
    C("r046-ok-verified", "CF046", "download then verify the checksum",
      {"Dockerfile": "FROM python:3.12-slim\nRUN curl -fsSLo /tmp/t.tgz https://example.com/t.tgz && echo \"abc  /tmp/t.tgz\" | sha256sum -c -\nUSER app\nCMD [\"python\"]\n"}),
    C("r046-ok-add-checksum", "CF046", "ADD with --checksum",
      {"Dockerfile": "FROM python:3.12-slim\nADD --checksum=sha256:" + "b" * 64 + " https://example.com/tool.tar.gz /opt/\nUSER app\nCMD [\"python\"]\n"}),
    C("r046-ok-copy", "CF046", "plain COPY",
      {"Dockerfile": "FROM python:3.12-slim\nCOPY . /app\nUSER app\nCMD [\"python\"]\n"}),

    # ================================================================ CF047 workflow-script-injection
    P("r047-issue-title", "CF047", "issue title pasted into run:",
      {".github/workflows/triage.yml": "name: triage\non:\n  issues:\n    types: [opened]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"New issue ${{ github.event.issue.title }}\"\n"}, "error"),
    P("r047-head-ref", "CF047", "branch name pasted into a multi-line script",
      {".github/workflows/branch.yml": "name: branch\non: [pull_request]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo start\n          git checkout ${{ github.head_ref }}\n"}, "error"),
    P("r047-github-script", "CF047", "comment body inside github-script",
      {".github/workflows/comment.yml": "name: comment\non:\n  issue_comment:\n    types: [created]\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/github-script@" + "c" * 40 + "\n        with:\n          script: |\n            const body = `${{ github.event.comment.body }}`;\n"}, "error"),
    C("r047-ok-env", "CF047", "value passed through env, used as a shell variable",
      {".github/workflows/triage.yml": "name: triage\non:\n  issues:\n    types: [opened]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"New issue $TITLE\"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n"}),
    C("r047-ok-trusted-expr", "CF047", "only trusted expressions in run:",
      {".github/workflows/build.yml": "name: build\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"sha ${{ github.sha }} py ${{ matrix.python }}\"\n"}),

    # ================================================================ CF048 workflow-mutable-action-ref
    P("r048-branch", "CF048", "third-party action on @main",
      {".github/workflows/ci.yml": "name: ci\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: someorg/some-action@main\n"}, "warning"),
    P("r048-tag", "CF048", "third-party action on a movable tag",
      {".github/workflows/ci.yml": "name: ci\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: someorg/some-action@v2\n"}, "note"),
    C("r048-ok-sha", "CF048", "pinned to a full commit SHA",
      {".github/workflows/ci.yml": "name: ci\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: someorg/some-action@" + "d" * 40 + "\n"}),
    C("r048-ok-first-party", "CF048", "first-party action on a version tag",
      {".github/workflows/ci.yml": "name: ci\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"}),
    C("r048-ok-local", "CF048", "local composite action",
      {".github/workflows/ci.yml": "name: ci\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/setup\n"}),

    # ================================================================ CF049 workflow-dangerous-permissions
    P("r049-write-all", "CF049", "permissions: write-all",
      {".github/workflows/rel.yml": "name: rel\non: [push]\npermissions: write-all\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"}, "warning"),
    P("r049-pwn-request", "CF049", "pull_request_target that checks out the PR head",
      {".github/workflows/pr.yml": "name: pr\non: pull_request_target\njobs:\n  p:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"}, "error"),
    C("r049-ok-read-only", "CF049", "least-privilege permissions",
      {".github/workflows/rel.yml": "name: rel\non: [push]\npermissions:\n  contents: read\njobs:\n  r:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"}),
    C("r049-ok-labeler", "CF049", "pull_request_target that never checks out PR code",
      {".github/workflows/label.yml": "name: label\non: pull_request_target\njobs:\n  l:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/labeler@v5\n"}),
    C("r049-ok-pull-request", "CF049", "plain pull_request may check out the head",
      {".github/workflows/test.yml": "name: test\non: pull_request\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"}),

    # ================================================================ CF050 insecure-config-setting
    P("r050-debug", "CF050", "DEBUG = True in the main settings",
      {"app/site_conf.py": "DEBUG = True\nINSTALLED_APPS = []\n"}, "warning"),
    P("r050-hosts", "CF050", "ALLOWED_HOSTS wildcard",
      {"app/site_hosts.py": "ALLOWED_HOSTS = ['*']\n"}, "warning"),
    P("r050-env-default", "CF050", "secret with a hard-coded fallback",
      {"app/site_env.py": "import os\n\nSIGNING_KEY = os.getenv('SIGNING_SECRET', 'changeme-dev-key')\n"}, "warning"),
    C("r050-ok-env-flag", "CF050", "debug driven by the environment, default off",
      {"app/site_ok1.py": "import os\n\nDEBUG = os.environ.get('DEBUG') == '1'\n"}),
    C("r050-ok-dev-settings", "CF050", "DEBUG True in a development settings file",
      {"app/settings_dev.py": "DEBUG = True\n"}),
    C("r050-ok-required-secret", "CF050", "secret required, no fallback",
      {"app/site_ok2.py": "import os\n\nSIGNING_KEY = os.environ['SIGNING_SECRET']\nOPTIONAL = os.getenv('SENTRY_SECRET')\n"}),
    C("r050-ok-nonsecret-default", "CF050", "a non-secret setting with a default, and a token URL",
      {"app/site_ok3.py": "import os\n\nREGION = os.getenv('REGION', 'eu-west-1')\nTOKEN_URL = os.getenv('TOKEN_URL', 'https://auth.example.com/token')\n"}),

    # ================================================================ CF051 missing-health-endpoint
    P("r051-no-health", "CF051", "containerised web service with no health check anywhere",
      {"Dockerfile": "FROM python:3.12-slim\nUSER app\nCMD [\"python\", \"-m\", \"app.web\"]\n"}, "note",
      base_extra={"app/web_h.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/')\ndef index():\n    return 'ok'\n"}),
    P("r051-fastapi", "CF051", "FastAPI service image with no probe",
      {"Dockerfile": "FROM python:3.12-slim\nUSER app\nCMD [\"uvicorn\", \"app.api:app\"]\n"}, "note",
      base_extra={"app/api_h.py": "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/items')\ndef items():\n    return []\n"}),
    C("r051-ok-healthcheck", "CF051", "Dockerfile HEALTHCHECK",
      {"Dockerfile": "FROM python:3.12-slim\nUSER app\nHEALTHCHECK CMD curl -f http://localhost:8000/ || exit 1\nCMD [\"python\", \"-m\", \"app.web\"]\n"},
      base_extra={"app/web_h.py": "from flask import Flask\n\napp = Flask(__name__)\n"}),
    C("r051-ok-route", "CF051", "the service exposes /healthz",
      {"Dockerfile": "FROM python:3.12-slim\nUSER app\nCMD [\"python\", \"-m\", \"app.web\"]\n"},
      base_extra={"app/web_h.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/healthz')\ndef healthz():\n    return 'ok'\n"}),
    C("r051-ok-not-web", "CF051", "a worker image, no web framework in the repo",
      {"Dockerfile": "FROM python:3.12-slim\nUSER app\nCMD [\"python\", \"-m\", \"app.worker\"]\n"}),
]


_DJ = "from django.db import transaction\nfrom app.tasks import notify\n"
_TASKS = {"app/tasks.py": "from celery import shared_task\n\n@shared_task(max_retries=3)\ndef notify():\n    return 1\n"}
_AI = "from openai import OpenAI\nclient = OpenAI()\n"
_BROKER = {"app/config.py": "CELERY_BROKER_URL = 'redis://localhost:6379/0'\n"}
CASES += [
    P("r052-with", "CF052", "dispatch in block", {"app/send.py": _DJ + "with transaction.atomic():\n    notify.delay()\n"}, "warning", base_extra=_TASKS),
    P("r052-decorator", "CF052", "aliased decorator", {"app/send.py": _DJ + "from django.db.transaction import atomic as tx\n@tx\ndef send():\n    notify.apply_async()\n"}, "warning", base_extra=_TASKS),
    C("r052-ok-callback", "CF052", "dispatch deferred", {"app/send.py": _DJ + "with transaction.atomic():\n    transaction.on_commit(lambda: notify.delay())\n"}, base_extra=_TASKS),
    C("r052-ok-after", "CF052", "dispatch after exit", {"app/send.py": _DJ + "with transaction.atomic():\n    value = 1\nnotify.delay(value)\n"}, base_extra=_TASKS),
    P("r053-task", "CF053", "broker and consumer", {"app/jobs.py": "from celery import shared_task\n@shared_task\ndef sync():\n    return 1\n"}, "note", base_extra=_BROKER),
    P("r053-alias", "CF053", "named consumer", {"app/jobs.py": "from celery import shared_task as task\n@task(name='sync')\ndef sync():\n    return 2\n"}, "note", base_extra=_BROKER),
    C("r053-ok-bound", "CF053", "explicit bound", {"app/jobs.py": "from celery import shared_task\n@shared_task(max_retries=4)\ndef sync():\n    return 1\n"}, base_extra=_BROKER),
    C("r053-ok-unknown", "CF053", "no broker evidence", {"app/jobs.py": "from celery import shared_task\n@shared_task\ndef sync():\n    return 1\n"}),
    P("r054-embed", "CF054", "embedding per input", {"app/embed.py": _AI + "def embed(rows):\n    return [client.embeddings.create(input=x, model='m') for x in rows]\n"}, "note"),
    P("r054-bedrock", "CF054", "per-item model", {"app/embed.py": "import boto3\nservice = boto3.client('bedrock-runtime')\ndef run(rows):\n    for row in rows:\n        service.invoke_model(body=row, modelId='m')\n"}, "note"),
    C("r054-ok-batch", "CF054", "one batch", {"app/embed.py": _AI + "def embed(rows):\n    return client.embeddings.create(input=rows, model='m')\n"}),
    C("r054-ok-local", "CF054", "unrelated local API", {"app/embed.py": "def embed(rows, local):\n    return [local.embeddings.create(input=x) for x in rows]\n"}),
    P("r055-response", "CF055", "no response cap", {"app/ask.py": _AI + "client.responses.create(input='hi', model='m')\n"}, "note"),
    P("r055-chat", "CF055", "no completion cap", {"app/ask.py": _AI + "client.chat.completions.create(messages=[], model='m')\n"}, "note"),
    C("r055-ok-cap", "CF055", "response cap", {"app/ask.py": _AI + "client.responses.create(input='hi', model='m', max_output_tokens=50)\n"}),
    C("r055-ok-chat", "CF055", "chat cap", {"app/ask.py": _AI + "client.chat.completions.create(messages=[], model='m', max_completion_tokens=10)\n"}),
]
for _name, _bad, _good in [
    ("image", "<img src='x'>", "<img alt='' src='x'>"),
    ("lang", "<html>", "<html lang='en'>"),
    ("form", "<input id='q'>", "<input id='q'><label for='q'>Query</label>"),
    ("icon", "<button><svg/></button>", "<button aria-label='Go'><svg/></button>"),
    ("link", "<a href='/'><i/></a>", "<a href='/'><i/>Home</a>"),
    ("tab", "<div tabindex='2'>", "<div tabindex='0'>"),
]:
    CASES.extend([
        P(f"r056-{_name}", "CF056", _name, {"templates/ui.jinja2": _bad}, "note"),
        C(f"r056-ok-{_name}", "CF056", _name, {"templates/ui.html": _good}),
    ])


def _pairs(num, path, pairs):
    for name, bad, good, level in pairs:
        rule = f"CF{num:03}"
        CASES.extend([
            P(f"r{num:03}-{name}", rule, name, {path: bad + "\n"}, level),
            C(f"r{num:03}-ok-{name}", rule, name, {path: good + "\n"}),
        ])


_POD = "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  containers:\n  - name: web\n    image: web:1\n"
_LIMITS = "    resources: {requests: {cpu: 100m}, limits: {cpu: 200m}}\n"
_pairs(57, "k8s/web.yaml", [
    ("privilege", _POD + _LIMITS + "    securityContext: {privileged: true}", _POD + _LIMITS + "    securityContext: {privileged: false}", "warning"),
    ("root", _POD + _LIMITS + "    securityContext: {runAsUser: 0}", _POD + _LIMITS + "    securityContext: {runAsUser: 1001}", "warning"),
    ("network", _POD + _LIMITS + "  hostNetwork: true", _POD + _LIMITS + "  hostNetwork: false", "warning"),
])
_pairs(58, "k8s/web.yaml", [
    ("limits", _POD, _POD + _LIMITS, "note"),
    ("image", _POD.replace("web:1", "web:latest") + _LIMITS, _POD.replace("web:1", "web:2") + _LIMITS, "note"),
    ("probe", _POD + _LIMITS + "    ports: [{containerPort: 80}]", _POD + _LIMITS + "    ports: [{containerPort: 80}]\n    readinessProbe: {tcpSocket: {port: 80}}\n    livenessProbe: {tcpSocket: {port: 80}}", "note"),
])
_DB = "services:\n  db:\n    image: postgres:16\n    volumes: [data:/var/lib/postgresql/data]\n"
_pairs(59, "compose.yaml", [
    ("ports", _DB + "    ports: ['5432:5432']", _DB + "    ports: ['127.0.0.1:5432:5432']", "warning"),
    ("privileged", "services:\n  app: {image: app:1, privileged: true}", "services:\n  app: {image: app:1, privileged: false}", "warning"),
])
_pairs(60, "docker-compose.yml", [
    ("list", _DB + "  api: {depends_on: [db]}", _DB + "    healthcheck: {test: pg_isready}\n  api: {depends_on: [db]}", "note"),
    ("map", _DB + "  api: {depends_on: {db: {condition: service_started}}}", _DB + "  api: {image: api:1}", "note"),
])
_WF = "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps: [{run: pytest}]\n  deploy:\n    runs-on: ubuntu-latest\n"
_GATE = "    needs: test\n    environment: production\n"
_pairs(61, ".github/workflows/release.yml", [
    ("approval", _WF + "    steps: [{run: ./deploy}]", _WF + _GATE + "    steps: [{run: ./deploy}]", "note"),
    ("migration", _WF + _GATE + "    steps: [{run: python manage.py migrate}]", _WF + _GATE + "    steps: [{run: pg_dump}, {run: python manage.py migrate}]", "note"),
])
_pairs(62, "infra/main.tf", [
    ("acl", 'resource "aws_s3_bucket" "docs" { acl = "public-read" }', 'resource "aws_s3_bucket" "docs" { acl = "private" }', "warning"),
    ("storage", 'resource "aws_db_instance" "db" { storage_encrypted = false }', 'resource "aws_db_instance" "db" { storage_encrypted = true }', "warning"),
    ("lock", 'terraform {\n backend "s3" { bucket = "state" }\n}', 'terraform {\n backend "s3" {\n bucket = "state"\n use_lockfile = true\n }\n}', "note"),
    ("ssh", 'resource "aws_security_group" "ssh" {\n ingress {\n from_port = 22\n to_port = 22\n cidr_blocks = ["0.0.0.0/0"]\n }\n}', 'resource "aws_security_group" "ssh" {\n ingress {\n from_port = 22\n to_port = 22\n cidr_blocks = ["10.0.0.0/8"]\n }\n}', "warning"),
])
CASES.extend([
    P("r063-example", "CF063", "missing example", {"app/config.py": "import os\nREGION = os.environ['REGION']\n"}, "note", base_extra={"env.example": "HOST=\n"}),
    C("r063-ok-example", "CF063", "documented example", {"app/config.py": "import os\nREGION = os.environ['REGION']\n"}, base_extra={"env.example": "REGION=\n"}),
    P("r063-startup", "CF063", "unchecked startup", {"app/config.py": "import os\nREGION = os.getenv('REGION')\n"}, "note"),
    C("r063-ok-startup", "CF063", "validated", {"app/config.py": "import os\nREGION = os.getenv('REGION')\nif not REGION:\n    raise ValueError('missing region')\n"}),
])

_VIEW = FLASK + "@app.post('/lookup')\ndef lookup():\n    "
_pairs(64, "app/search.py", [
    ("form", _VIEW+"return request.form['name']", _VIEW+"if 'name' not in request.form:\n        return 'bad', 400\n    return request.form['name']", "note"),
    ("json", _VIEW+"return request.json['count']", _VIEW+"return int(request.json['count'])", "note"),
])
_pairs(65, "templates/user.html", [
    ("filter", "{{ request.args.name|safe }}", "{{ request.args.name }}", "warning"),
    ("post", "{{ request.POST.title | safe }}", "{{ request.POST.title | escape }}", "warning"),
])
_HTTP = "import requests\n" + _VIEW
_GET = "requests.get('https://example.org', timeout=3)"
_pairs(66, "app/service.py", [
    ("get", _HTTP+"return "+_GET, _HTTP+"try:\n        return "+_GET+"\n    except requests.RequestException:\n        return 'offline'", "note"),
    ("post", _HTTP+"return "+_GET.replace(".get", ".post"), "import requests\ndef local():\n    return "+_GET, "note"),
])
_pairs(67, "app/logs.py", [
    ("print", _VIEW+"print('started')", "def local():\n    print('started')", "note"),
    ("log", "import logging\n"+_VIEW+"logging.info('hello')", "import logging\n"+_VIEW+"logging.info('hello', extra={'request_id': 'local'})", "note"),
])
_pairs(68, "app/profile.py", [
    ("query", "def link(email):\n    return '/profile?email=' + email", "def link(uid):\n    return '/profile?id=' + uid", "note"),
    ("model", "from django.db import models\nclass Person(models.Model):\n    email = models.EmailField()", "from django.db import models\nclass Person(models.Model):\n    email = models.EmailField()\n    expires_at = models.DateTimeField()", "note"),
])
_pairs(69, "app/worker.py", [
    ("queue", "import queue\nq = queue.Queue()", "import queue\nq = queue.Queue(20)", "note"),
    ("async", "import asyncio\nq = asyncio.Queue(maxsize=0)", "import asyncio\nq = asyncio.Queue(maxsize=20)", "note"),
])
_pairs(70, "compose.yml", [
    ("pg", "services:\n  db: {image: postgres:16}", _DB, "note"),
    ("mysql", "services:\n  db: {image: mysql:8}", _DB.replace("postgres:16", "mysql:8").replace("postgresql/data","mysql"), "note"),
])
for _var in ("REGION", "ZONE"):
    _setting = {"app/location.py": f"import os\nVALUE = os.environ['{_var}']\n"}
    CASES.extend([
        P("r071-"+_var.lower(), "CF071", "missing setting", _setting, "note", base_extra={"README.md": "# Environment\nHOST\n"}),
        C("r071-ok-"+_var.lower(), "CF071", "documented setting", _setting, base_extra={"README.md": "# Environment\n"+_var+"\n"}),
    ])
_ALERT = "groups:\n- name: api\n  rules:\n  - alert: Down\n    expr: up == 0\n"
_LABEL = "    labels: {severity: page}\n"
_BOOK = "    annotations: {runbook_url: 'https://example.org/run'}\n"
_pairs(72, "alerts.yml", [
    ("severity", _ALERT+_BOOK, _ALERT+_LABEL+_BOOK, "note"),
    ("runbook", _ALERT+_LABEL, _ALERT+_BOOK+_LABEL, "note"),
])
for _pkg in ("demo", "widget"):
    _lock = '{"lockfileVersion":3,"packages":{"node_modules/'+_pkg+'":{"version":"1.0.0","resolved":"https://example.org/'+_pkg+'.tgz"'
    _pairs(73, "package-lock.json", [(_pkg, _lock+'}}}', _lock+',"integrity":"sha512-YWJj"}}}', "note")])
