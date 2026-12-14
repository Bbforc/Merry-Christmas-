import os, json, secrets, hmac, sqlite3, datetime, time
from flask import Flask, request, session, send_file, abort, jsonify
app=Flask(__name__,static_folder=None)
app.secret_key=os.environ['SESSION_SECRET']
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',SESSION_COOKIE_SECURE=True)
DB=os.getenv('DB_PATH','vault.db')
def db(): return sqlite3.connect(DB)
with db() as c:
 c.execute('create table if not exists settings (id integer primary key, data text)')
 c.execute('insert or ignore into settings values(1,?)',(json.dumps({'status':0,'ticket':False}),))
 c.execute('create table if not exists attempts (ip text, stamp real)')
def settings():
 with db() as c:return json.loads(c.execute('select data from settings where id=1').fetchone()[0])
def christmas():return datetime.datetime.now(datetime.timezone.utc)>=datetime.datetime(2026,12,25,4,tzinfo=datetime.timezone.utc)
@app.get('/')
def home():return send_file('public/index.html')
@app.post('/login')
def login():
 d=request.get_json(silent=True) or {}
 ip=request.headers.get('X-Forwarded-For',request.remote_addr or '').split(',')[-1].strip()
 now=time.time()
 with db() as c:
  c.execute('delete from attempts where stamp<?',(now-900,))
  if c.execute('select count(*) from attempts where ip=?',(ip,)).fetchone()[0]>=10:return jsonify(error='Try later'),429
  c.execute('insert into attempts values(?,?)',(ip,now))
 role=d.get('role'); key={'lou':'LOU_PASSWORD','admin':'ADMIN_PASSWORD'}.get(role)
 if not key or not os.environ.get(key) or not hmac.compare_digest(str(d.get('password','')).encode(),os.environ[key].encode()):return jsonify(error='Incorrect credentials'),403
 with db() as c:c.execute('delete from attempts where ip=?',(ip,))
 session.clear();session['role']=role;session['csrf']=secrets.token_hex(24);return jsonify(ok=True)
@app.post('/logout')
def logout():session.clear();return jsonify(ok=True)
@app.get('/api')
def api():
 role=session.get('role')
 if role not in ('lou','admin'):return jsonify(role=None)
 s=settings()
 now=datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-4))); day=max(0,min(11,(now.date()-datetime.date(2026,12,14)).days))
 return jsonify(role=role,csrf=session['csrf'],status=s['status'],ticket=s['ticket'],pin=os.getenv('VAULT_PIN','') if role=='lou' and christmas() else '',day=day,christmas=christmas())
@app.post('/admin')
def admin():
 if session.get('role')!='admin' or request.headers.get('X-CSRF')!=session.get('csrf'):abort(403)
 d=request.get_json(silent=True) or {}; status=d.get('status')
 if type(status)!=int or status not in range(4):abort(400)
 with db() as c:c.execute('update settings set data=? where id=1',(json.dumps(dict(status=status,ticket=bool(d.get('ticket')))),))
 return jsonify(ok=True)
@app.get('/ticket')
def ticket():
 if session.get('role')!='admin' and (session.get('role')!='lou' or not settings()['ticket']):abort(403)
 return send_file('ticket.png',max_age=0)
@app.after_request
def no_cache(r):
 r.headers['Cache-Control']='no-store'
 r.headers['X-Content-Type-Options']='nosniff'
 r.headers['X-Frame-Options']='DENY'
 return r
