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
c.post('/admin/logout')
assert c.get('/admin').status_code == 302
for _ in range(5):
    c.post('/admin/login', data={'id': 'admin', 'pw': 'no'})
assert '시도가 많습니다' in c.post('/admin/login', data={'id': 'admin', 'pw': 'pw-test'}).get_data(as_text=True)  # 5회 실패 잠금
print('ok')
