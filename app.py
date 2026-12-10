"""AYU SPACE 문의 접수 + 어드민.

정적 페이지(site/)는 nginx 가 직접 내보내고, 이 앱은 두 가지만 한다.
  POST /api/inquiry   문의 폼 저장 (SQLite)
  /admin              로그인 후 문의 목록 보기

설정(.env → systemd EnvironmentFile): SECRET_KEY, ADMIN_ID, ADMIN_PW, DB_PATH
"""
import hmac
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, g, jsonify, redirect, render_template_string, request, session, url_for

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get('DB_PATH', os.path.join(BASE, 'data', 'inquiries.db'))
ADMIN_ID = os.environ.get('ADMIN_ID', 'admin')
ADMIN_PW = os.environ.get('ADMIN_PW', '')
KST = timezone(timedelta(hours=9))

# (폼 필드, 화면 이름, 최대 길이)
FIELDS = [
    ('company', '회사/대행사', 100), ('contactName', '담당자', 60), ('phone', '연락처', 40),
    ('email', '이메일', 120), ('eventType', '행사 유형', 60), ('space', '희망 구역', 60),
    ('date', '희망 일시', 200), ('pax', '예상 인원/F&B', 200), ('note', '요청사항', 3000),
]
REQUIRED = ('company', 'contactName', 'phone')

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or os.urandom(24)
app.config.update(
    MAX_CONTENT_LENGTH=64 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '1') == '1',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
)


def db():
    if 'db' not in g:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute(
            'CREATE TABLE IF NOT EXISTS inquiries (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, ip TEXT, '
            + ', '.join('"%s" TEXT' % f for f, _, _ in FIELDS) + ')')
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop('db', None)
    if conn:
        conn.close()


def client_ip():
    return request.headers.get('X-Real-IP') or request.remote_addr or ''


@app.post('/api/inquiry')
def inquiry():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(ok=False, error='bad request'), 400
    row = {f: str(data.get(f) or '').strip()[:n] for f, _, n in FIELDS}
    if not all(row[f] for f in REQUIRED):
        return jsonify(ok=False, error='required'), 400
    conn, ip, now = db(), client_ip(), datetime.now(KST)
    # 같은 IP 는 20초에 1건 (연타·스팸 방지)
    last = conn.execute('SELECT created_at FROM inquiries WHERE ip = ? ORDER BY id DESC LIMIT 1', (ip,)).fetchone()
    if last and (now - datetime.fromisoformat(last[0])).total_seconds() < 20:
        return jsonify(ok=False, error='too many'), 429
    cols = ['created_at', 'ip'] + [f for f, _, _ in FIELDS]
    conn.execute('INSERT INTO inquiries (%s) VALUES (%s)' % (', '.join('"%s"' % c for c in cols), ', '.join('?' * len(cols))),
                 [now.isoformat(timespec='seconds'), ip] + [row[f] for f, _, _ in FIELDS])
    conn.commit()
    return jsonify(ok=True)


# ---------------- admin ----------------
FAILS = {}  # ip -> [실패 횟수, 마지막 실패 시각]. ponytail: 프로세스 메모리 — gunicorn 워커 1개 전제, 늘리면 DB 로 옮길 것
MAX_FAILS, LOCK_SEC = 5, 600


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not session.get('admin'):
            return redirect(url_for('login'))
        return view(*a, **kw)
    return wrapped


@app.after_request
def no_index(resp):
    if request.path.startswith('/admin'):
        resp.headers['X-Robots-Tag'] = 'noindex, nofollow'
        resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/admin/login', methods=['GET', 'POST'])
def login():
    error = ''
    if request.method == 'POST':
        ip = client_ip()
        count, last = FAILS.get(ip, (0, 0))
        if count >= MAX_FAILS and time.time() - last < LOCK_SEC:
            error = '로그인 시도가 많습니다. 10분 뒤 다시 시도해 주세요.'
        else:
            ok_id = hmac.compare_digest(request.form.get('id', '').encode(), ADMIN_ID.encode())
            ok_pw = hmac.compare_digest(request.form.get('pw', '').encode(), ADMIN_PW.encode())
            if ADMIN_PW and ok_id and ok_pw:
                FAILS.pop(ip, None)
                session.clear()
                session.permanent = True
                session['admin'] = True
                return redirect(url_for('admin'))
            FAILS[ip] = (count + 1 if time.time() - last < LOCK_SEC else 1, time.time())
            error = '아이디 또는 비밀번호가 맞지 않습니다.'
    return render_template_string(LOGIN_HTML, error=error)


@app.post('/admin/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.get('/admin')
@app.get('/admin/')
@login_required
def admin():
    rows = db().execute('SELECT * FROM inquiries ORDER BY id DESC LIMIT 500').fetchall()
    return render_template_string(ADMIN_HTML, rows=rows, fields=FIELDS)


STYLE = '''<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<link rel="icon" href="/favicon.ico">
<style>
*{box-sizing:border-box}body{margin:0;font:14px/1.6 "Noto Sans KR","Malgun Gothic",sans-serif;color:#121210;background:#F5F4F1}
header{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:16px 24px;background:#111110;color:#fff}
header b{font:500 18px Georgia,serif;letter-spacing:.28em}header span{font-size:12px;color:#C0A377;margin-left:12px;letter-spacing:.08em}
button,.btn{font:inherit;cursor:pointer;border:1px solid #121210;background:#121210;color:#fff;padding:9px 18px;border-radius:2px}
header button{background:none;border-color:rgba(255,255,255,.4)}
main{max-width:1200px;margin:0 auto;padding:24px}
.card{background:#fff;border:1px solid #D8D5CD;margin-bottom:12px}
summary{display:grid;grid-template-columns:150px 1.2fr 1fr 1fr 1.4fr;gap:12px;padding:14px 18px;cursor:pointer;list-style:none;align-items:center}
summary::-webkit-details-marker{display:none}summary time{color:#8B8981;font-size:12.5px}summary b{font-weight:600}
details[open] summary{border-bottom:1px solid #E7E4DD;background:#FAF9F6}
dl{margin:0;padding:6px 18px 16px;display:grid;grid-template-columns:130px 1fr}
dt,dd{margin:0;padding:9px 0;border-bottom:1px solid #F0EEE8}dt{color:#8B8981;font-size:12px}dd{white-space:pre-wrap;word-break:break-word}
.empty{padding:60px 20px;text-align:center;color:#8B8981;background:#fff;border:1px dashed #D8D5CD}
.count{margin:0 0 16px;color:#57564F}
form.login{max-width:340px;margin:12vh auto;background:#fff;border:1px solid #D8D5CD;padding:30px}
form.login h1{margin:0 0 20px;font:500 20px Georgia,serif;letter-spacing:.28em;text-align:center}
form.login label{display:block;font-size:12px;color:#57564F;margin-top:14px}
form.login input{width:100%;margin-top:6px;padding:11px 12px;font:inherit;border:1px solid #D8D5CD;border-radius:2px}
form.login button{width:100%;margin-top:22px;padding:12px}.err{margin-top:14px;color:#A3341F;font-size:13px}
@media (max-width:760px){summary{grid-template-columns:1fr 1fr}summary span:nth-of-type(n+3){display:none}dl{grid-template-columns:96px 1fr}main{padding:14px}}
</style>'''

LOGIN_HTML = '''<!DOCTYPE html><html lang="ko"><head><title>AYU SPACE 관리자 로그인</title>''' + STYLE + '''</head><body>
<form class="login" method="post">
  <h1>AYU SPACE</h1>
  <label for="id">아이디</label><input id="id" name="id" autocomplete="username" required autofocus>
  <label for="pw">비밀번호</label><input id="pw" name="pw" type="password" autocomplete="current-password" required>
  <button type="submit">로그인</button>
  {% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}
</form></body></html>'''

ADMIN_HTML = '''<!DOCTYPE html><html lang="ko"><head><title>AYU SPACE 대관 문의 목록</title>''' + STYLE + '''</head><body>
<header><div><b>AYU SPACE</b><span>대관 문의</span></div>
  <form method="post" action="{{ url_for('logout') }}"><button type="submit">로그아웃</button></form></header>
<main>
  <p class="count">접수된 문의 {{ rows|length }}건 · 최근 순 (줄을 누르면 전체 내용이 열립니다)</p>
  {% for r in rows %}
  <details class="card">
    <summary><time>{{ r['created_at'][:16].replace('T', ' ') }}</time><b>{{ r['company'] }}</b><span>{{ r['contactName'] }}</span><span>{{ r['phone'] }}</span><span>{{ r['eventType'] }} · {{ r['space'] }}</span></summary>
    <dl>{% for f, label, _ in fields %}{% if r[f] %}<dt>{{ label }}</dt><dd>{% if f == 'phone' %}<a href="tel:{{ r[f] }}">{{ r[f] }}</a>{% elif f == 'email' %}<a href="mailto:{{ r[f] }}">{{ r[f] }}</a>{% else %}{{ r[f] }}{% endif %}</dd>{% endif %}{% endfor %}
      <dt>접수 번호</dt><dd>#{{ r['id'] }}</dd></dl>
  </details>
  {% else %}
  <p class="empty">아직 접수된 문의가 없습니다.</p>
  {% endfor %}
</main></body></html>'''
