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

from werkzeug.security import check_password_hash, generate_password_hash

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
        g.db.execute('CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT)')
        if 'done' not in [c[1] for c in g.db.execute('PRAGMA table_info(inquiries)')]:   # 먼저 만들어진 DB 에 확인 표시 칸 추가
            g.db.execute('ALTER TABLE inquiries ADD COLUMN done INTEGER NOT NULL DEFAULT 0')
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


def check_pw(pw):
    """어드민에서 바꾼 비밀번호(DB, 해시)가 있으면 그것, 없으면 .env 의 ADMIN_PW."""
    row = db().execute("SELECT v FROM settings WHERE k = 'admin_pw_hash'").fetchone()
    if row:
        return check_password_hash(row[0], pw)
    return bool(ADMIN_PW) and hmac.compare_digest(pw.encode(), ADMIN_PW.encode())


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
            if check_pw(request.form.get('pw', '')) and ok_id:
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


@app.post('/admin/inquiry/<int:iid>/done')
@login_required
def toggle_done(iid):
    db().execute('UPDATE inquiries SET done = 1 - done WHERE id = ?', (iid,))
    db().commit()
    return redirect(url_for('admin') + '#q%d' % iid)


@app.post('/admin/inquiry/<int:iid>/delete')
@login_required
def delete(iid):
    db().execute('DELETE FROM inquiries WHERE id = ?', (iid,))
    db().commit()
    return redirect(url_for('admin'))


@app.route('/admin/password', methods=['GET', 'POST'])
@login_required
def password():
    msg, ok = '', False
    if request.method == 'POST':
        cur, new, new2 = (request.form.get(k, '') for k in ('cur', 'new', 'new2'))
        if not check_pw(cur):
            msg = '현재 비밀번호가 맞지 않습니다.'
        elif len(new) < 8:
            msg = '새 비밀번호는 8자 이상으로 정해 주세요.'
        elif new != new2:
            msg = '새 비밀번호 두 칸이 서로 다릅니다.'
        else:
            db().execute("INSERT OR REPLACE INTO settings (k, v) VALUES ('admin_pw_hash', ?)", (generate_password_hash(new),))
            db().commit()
            msg, ok = '비밀번호를 바꿨습니다. 다음 로그인부터 새 비밀번호를 쓰세요.', True
    return render_template_string(PASSWORD_HTML, msg=msg, ok=ok)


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
header button{background:none;border-color:rgba(255,255,255,.4)}header nav{display:flex;align-items:center;gap:18px}header a{color:#fff;font-size:13px}
.ok{margin-top:14px;color:#2E6B3A;font-size:13px}form.login .back{display:block;margin-top:16px;text-align:center;font-size:13px;color:#57564F}
main{max-width:1200px;margin:0 auto;padding:24px}
.card{background:#fff;border:1px solid #D8D5CD;margin-bottom:12px}
summary{display:grid;grid-template-columns:72px 140px 1.2fr 1fr 1fr 1.4fr;gap:12px;padding:14px 18px;cursor:pointer;list-style:none;align-items:center}
summary::-webkit-details-marker{display:none}summary time{color:#8B8981;font-size:12.5px}summary b{font-weight:600}
details[open] summary{border-bottom:1px solid #E7E4DD;background:#FAF9F6}
dl{margin:0;padding:6px 18px 16px;display:grid;grid-template-columns:130px 1fr}
dt,dd{margin:0;padding:9px 0;border-bottom:1px solid #F0EEE8}dt{color:#8B8981;font-size:12px}dd{white-space:pre-wrap;word-break:break-word}
.tag{font-size:11px;font-weight:600;padding:3px 0;text-align:center;border:1px solid #8A6A3C;color:#8A6A3C}.tag.is-done{border-color:#D8D5CD;color:#8B8981}
.card.is-done summary b,.card.is-done summary span{color:#8B8981}
.acts{display:flex;gap:8px;padding:0 18px 18px}.acts button{padding:8px 16px;font-size:13px}.acts .line{background:#fff;color:#121210}.acts .del{background:#fff;border-color:#C9B4AE;color:#A3341F}.acts form:last-child{margin-left:auto}
.empty{padding:60px 20px;text-align:center;color:#8B8981;background:#fff;border:1px dashed #D8D5CD}
.count{margin:0 0 16px;color:#57564F}
form.login{max-width:340px;margin:12vh auto;background:#fff;border:1px solid #D8D5CD;padding:30px}
form.login h1{margin:0 0 20px;font:500 20px Georgia,serif;letter-spacing:.28em;text-align:center}
form.login label{display:block;font-size:12px;color:#57564F;margin-top:14px}
form.login input{width:100%;margin-top:6px;padding:11px 12px;font:inherit;border:1px solid #D8D5CD;border-radius:2px}
form.login button{width:100%;margin-top:22px;padding:12px}.err{margin-top:14px;color:#A3341F;font-size:13px}
@media (max-width:760px){summary{grid-template-columns:64px 1fr 1fr}summary span:not(.tag){display:none}dl{grid-template-columns:96px 1fr}main{padding:14px}}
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
  <nav><a href="{{ url_for('password') }}">비밀번호 변경</a><form method="post" action="{{ url_for('logout') }}"><button type="submit">로그아웃</button></form></nav></header>
<main>
  <p class="count">접수된 문의 {{ rows|length }}건 · 미확인 {{ rows|rejectattr('done')|list|length }}건 · 최근 순 (줄을 누르면 전체 내용이 열립니다)</p>
  {% for r in rows %}
  <details class="card{{ ' is-done' if r['done'] }}" id="q{{ r['id'] }}">
    <summary><span class="tag{{ ' is-done' if r['done'] }}">{{ '확인' if r['done'] else '새 문의' }}</span><time>{{ r['created_at'][:16].replace('T', ' ') }}</time><b>{{ r['company'] }}</b><span>{{ r['contactName'] }}</span><span>{{ r['phone'] }}</span><span>{{ r['eventType'] }} · {{ r['space'] }}</span></summary>
    <dl>{% for f, label, _ in fields %}{% if r[f] %}<dt>{{ label }}</dt><dd>{% if f == 'phone' %}<a href="tel:{{ r[f] }}">{{ r[f] }}</a>{% elif f == 'email' %}<a href="mailto:{{ r[f] }}">{{ r[f] }}</a>{% else %}{{ r[f] }}{% endif %}</dd>{% endif %}{% endfor %}
      <dt>접수 번호</dt><dd>#{{ r['id'] }}</dd></dl>
    <div class="acts">
      <form method="post" action="{{ url_for('toggle_done', iid=r['id']) }}"><button type="submit" class="{{ 'line' if r['done'] }}">{{ '미확인으로 되돌리기' if r['done'] else '확인 완료로 표시' }}</button></form>
      <form method="post" action="{{ url_for('delete', iid=r['id']) }}" onsubmit="return confirm('이 문의를 삭제할까요? 되돌릴 수 없습니다.')"><button type="submit" class="del">삭제</button></form>
    </div>
  </details>
  {% else %}
  <p class="empty">아직 접수된 문의가 없습니다.</p>
  {% endfor %}
</main></body></html>'''

PASSWORD_HTML = '''<!DOCTYPE html><html lang="ko"><head><title>AYU SPACE 관리자 비밀번호 변경</title>''' + STYLE + '''</head><body>
<form class="login" method="post">
  <h1>비밀번호 변경</h1>
  <label for="cur">현재 비밀번호</label><input id="cur" name="cur" type="password" autocomplete="current-password" required autofocus>
  <label for="new">새 비밀번호 (8자 이상)</label><input id="new" name="new" type="password" autocomplete="new-password" minlength="8" required>
  <label for="new2">새 비밀번호 확인</label><input id="new2" name="new2" type="password" autocomplete="new-password" minlength="8" required>
  <button type="submit">변경</button>
  {% if msg %}<p class="{{ 'ok' if ok else 'err' }}" role="status">{{ msg }}</p>{% endif %}
  <a class="back" href="{{ url_for('admin') }}">문의 목록으로</a>
</form></body></html>'''
