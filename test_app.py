"""python test_app.py — 문의 저장·로그인·목록이 깨지면 실패한다."""
import os
import tempfile

os.environ.update(DB_PATH=os.path.join(tempfile.mkdtemp(), 't.db'), ADMIN_ID='admin', ADMIN_PW='pw-test', COOKIE_SECURE='0', SECRET_KEY='t')
import app as m  # noqa: E402

c = m.app.test_client()
good = {'company': '<b>테스트</b>프로덕션', 'contactName': '김담당', 'phone': '010-0000-0000', 'note': '야간 촬영'}

assert c.post('/api/inquiry', json={'company': 'x'}).status_code == 400            # 필수값 누락
assert c.post('/api/inquiry', json=good).status_code == 200                         # 저장
assert c.post('/api/inquiry', json=good).status_code == 429                         # 같은 IP 연타 차단
assert c.get('/admin').status_code == 302                                           # 로그인 전에는 못 봄
assert '맞지 않습니다' in c.post('/admin/login', data={'id': 'admin', 'pw': 'no'}).get_data(as_text=True)
assert c.post('/admin/login', data={'id': 'admin', 'pw': 'pw-test'}).status_code == 302
page = c.get('/admin').get_data(as_text=True)
assert '김담당' in page and '야간 촬영' in page and '&lt;b&gt;테스트' in page and '<b>테스트' not in page  # 표시 + HTML 이스케이프
# 확인 표시 ↔ 되돌리기, 삭제 (로그인 없이는 불가)
assert '새 문의' in page and '미확인 1건' in page
c.post('/admin/inquiry/1/done'); page = c.get('/admin').get_data(as_text=True)
assert '미확인 0건' in page and '미확인으로 되돌리기' in page
c.post('/admin/inquiry/1/done'); assert '미확인 1건' in c.get('/admin').get_data(as_text=True)
anon = m.app.test_client()
assert anon.post('/admin/inquiry/1/delete').status_code == 302 and '김담당' in c.get('/admin').get_data(as_text=True)
c.post('/admin/inquiry/1/delete'); assert '아직 접수된 문의가 없습니다' in c.get('/admin').get_data(as_text=True)
# 비밀번호 변경: 현재 비번 틀림 / 짧음 / 성공 → 옛 비번은 막히고 새 비번으로 로그인
pw = lambda cur, new, new2=None: c.post('/admin/password', data={'cur': cur, 'new': new, 'new2': new2 or new}).get_data(as_text=True)
assert '현재 비밀번호가 맞지' in pw('no', 'new-pass-123') and '8자 이상' in pw('pw-test', 'short') and '서로 다릅니다' in pw('pw-test', 'new-pass-123', 'x' * 9)
assert '바꿨습니다' in pw('pw-test', 'new-pass-123')
c.post('/admin/logout')
assert c.get('/admin').status_code == 302 and c.get('/admin/password').status_code == 302
assert '맞지 않습니다' in c.post('/admin/login', data={'id': 'admin', 'pw': 'pw-test'}).get_data(as_text=True)
assert c.post('/admin/login', data={'id': 'admin', 'pw': 'new-pass-123'}).status_code == 302
c.post('/admin/logout')
for _ in range(5):
    c.post('/admin/login', data={'id': 'admin', 'pw': 'no'})
assert '시도가 많습니다' in c.post('/admin/login', data={'id': 'admin', 'pw': 'new-pass-123'}).get_data(as_text=True)  # 5회 실패 잠금
print('ok')
