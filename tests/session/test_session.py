import http.server, subprocess, pathlib, os, threading, time, re, signal, json, sys, tempfile, shlex
if len(sys.argv) != 3:
    sys.exit("usage: test_session.py /path/to/nginx /path/to/ngx_http_auth_spnego_module.so")
NGINX=pathlib.Path(sys.argv[1]).resolve()
MOD=pathlib.Path(sys.argv[2]).resolve()
fixture=pathlib.Path(__file__).resolve().with_name('make_ticket.c')
# Use disposable credentials and never touch any system keytab or config.
os.umask(0o077)
tmp=tempfile.TemporaryDirectory(prefix='spnego-session-test-')
LAB=pathlib.Path(tmp.name)
(LAB/'logs').mkdir()
(LAB/'krb5.conf').write_text("""[libdefaults]
 default_realm = SPNEGO.TEST
 clockskew = 1
 dns_lookup_kdc = false
 dns_lookup_realm = false
 rdns = false
 dns_canonicalize_hostname = false
[realms]
 SPNEGO.TEST = {
  kdc = 127.0.0.1:19999
  auth_to_local = RULE:[1:$1]
 }
[domain_realm]
 .test = SPNEGO.TEST
""")
flags=shlex.split(subprocess.check_output(['krb5-config','--libs','krb5'],text=True))
subprocess.run(['cc','-Wall','-Wextra','-Werror','-o',str(LAB/'make_ticket'),str(fixture),*flags],check=True)
(LAB/'session.key').write_bytes(os.urandom(32))
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=app.test','-keyout',str(LAB/'tls.key'),'-out',str(LAB/'tls.crt')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
ENV=dict(os.environ,KRB5_CONFIG=str(LAB/'krb5.conf'),KRB5CCNAME='FILE:'+str(LAB/'client.ccache'))
# Prevent the test from contacting any real KDC, even if the host has one.
ENV.pop('KRB5_KTNAME',None)
ENV.pop('KRB5_CLIENT_KTNAME',None)
ENV.pop('KRB5RCACHETYPE',None)
ENV['KRB5RCACHEDIR']=str(LAB)
subprocess.run([str(LAB/'make_ticket'),'FILE:'+str(LAB/'service.keytab'),ENV['KRB5CCNAME'],'600'],env=ENV,check=True)

PORT=18443
class Backend(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        if self.path.startswith('/to-same'):
            self.send_header('X-Accel-Redirect','/destination')
        if self.path.startswith('/to-different'):
            self.send_header('X-Accel-Redirect','/no-session')
        body=json.dumps({'user':self.headers.get('X-Authenticated-User',''),'authorization':self.headers.get('Authorization',''),'path':self.path,'worker':self.headers.get('X-Test-Worker','')}).encode()
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self,*args):pass
backend=http.server.ThreadingHTTPServer(('127.0.0.1',0),Backend)
threading.Thread(target=backend.serve_forever,daemon=True).start()
common=f'''
    auth_gss on;
    auth_gss_keytab {LAB}/service.keytab;
    auth_gss_service_name HTTP/app.test;
    auth_gss_map_to_local on;
    # Exercise the new upstream default (Basic fallback off).
    auth_gss_use_sessions on;
    auth_gss_session_timeout 20s;
    auth_gss_session_key_file {LAB}/session.key;
    proxy_set_header X-Authenticated-User $remote_user;
    proxy_set_header Authorization "";
    proxy_set_header X-Test-Worker $pid;
    proxy_buffering off;
    proxy_request_buffering off;
'''
proxy=f'proxy_pass http://127.0.0.1:{backend.server_port};'
locs=f'''
    location / {{ {proxy} }}
    location /no-session {{ auth_gss_use_sessions off; {proxy} }}
    location /denied {{ auth_gss_authorized_principal Nobody; {proxy} }}
    location /fallback {{ auth_gss_authorized_principal Nobody; error_page 403 =302 https://fallback.test/; {proxy} }}
    location /different-principal {{ auth_gss_service_name HTTP/other.test; {proxy} }}
    location /equivalent-principal {{ auth_gss_service_name HTTP/app.test@SPNEGO.TEST; {proxy} }}
    location /short-principal {{ auth_gss_service_name HTTP; {proxy} }}
    location /different-mapping {{ auth_gss_map_to_local off; {proxy} }}
    location /allowed {{ auth_gss_authorized_principal TestUser; {proxy} }}
    location /public {{ auth_gss off; {proxy} }}
    location /other-access {{ satisfy any; allow 127.0.0.1; deny all; {proxy} }}
    location /destination {{ {proxy} }}
    error_page 401 =401 /kerberos-failed.html;
    location = /kerberos-failed.html {{ internal; auth_gss off; root {LAB}; }}
'''
(LAB/'kerberos-failed.html').write_text('Kerberos login failed')
conf=f'''
load_module {MOD};
worker_processes 2;
env KRB5_CONFIG;
env KRB5RCACHEDIR;
pid {LAB}/nginx.pid;
error_log {LAB}/error.log debug;
daemon off;
events {{ worker_connections 128; }}
http {{
  access_log {LAB}/access.log;
  client_body_temp_path {LAB}/client_temp;
  proxy_temp_path {LAB}/proxy_temp;
  fastcgi_temp_path {LAB}/fastcgi_temp;
  uwsgi_temp_path {LAB}/uwsgi_temp;
  scgi_temp_path {LAB}/scgi_temp;
  server {{
    listen 127.0.0.1:{PORT} ssl;
    listen 127.0.0.1:18444 ssl;
    server_name app.test alias.test;
    ssl_certificate {LAB}/tls.crt;
    ssl_certificate_key {LAB}/tls.key;
    {common}
    {locs}
  }}
  server {{
    listen 127.0.0.1:{PORT} ssl;
    server_name other.test;
    ssl_certificate {LAB}/tls.crt;
    ssl_certificate_key {LAB}/tls.key;
    {common}
    location / {{ {proxy} }}
  }}
  server {{
    listen 127.0.0.1:18080;
    server_name app.test;
    {common}
    location / {{ {proxy} }}
  }}
}}
'''
path=LAB/'nginx.conf'
path.write_text(conf)
test=subprocess.run([str(NGINX),'-p',str(LAB),'-c',str(path),'-t'],env=ENV,capture_output=True,text=True)
print(test.stderr,flush=True)
if test.returncode:sys.exit(test.returncode)
p=subprocess.Popen([str(NGINX),'-p',str(LAB),'-c',str(path)],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
last_gss_header=None
def req(path='/',host='app.test',cookie=None,gss=False,authorization=None,http=False,port=None):
    global last_gss_header
    port=port or (18080 if http else PORT)
    cmd=['curl','--noproxy','*','-ksS','--max-time','5','--resolve',f'{host}:{port}:127.0.0.1','-D','-', '-o',str(LAB/'body.txt')]
    if cookie is not None:
        for value in cookie if isinstance(cookie,list) else [cookie]:
            cmd+=['-H','Cookie: '+value]
    if gss:cmd+=['--negotiate','-u',':','-v']
    if authorization:cmd+=['-H','Authorization: '+authorization]
    cmd+=[('http' if http else 'https')+f'://{host}:{port}{path}']
    x=subprocess.run(cmd,env=ENV,capture_output=True,text=True)
    if gss:
        sent=re.findall(r'^> Authorization: (Negotiate [A-Za-z0-9+/=]+)',x.stderr,re.M|re.I)
        last_gss_header=sent[-1] if sent else None
    statuses=re.findall(r'^HTTP/[^ ]+ (\d+)',x.stdout,re.M)
    if not statuses:
        raise RuntimeError('curl failed (verbose credentials intentionally omitted): '+str(x.returncode))
    cookies=re.findall(r'^Set-Cookie: (__Host-spnego-session=[^;\r\n]+)',x.stdout,re.M|re.I)
    body=(LAB/'body.txt').read_text()
    return int(statuses[-1]),statuses,cookies,body,x.stdout
def expect(name,res,status,user=None,cookie=False):
    got,seq,cookies,body,h=res
    assert got==status,(name,seq,h,body)
    if user is not None:
        assert json.loads(body)['user']==user,(name,body)
        assert json.loads(body)['authorization']=='',(name,'Authorization unexpectedly forwarded')
    if status==200 and not cookie and name!='session disabled Kerberos login':
        assert 'WWW-Authenticate: Negotiate' not in h,(name,'unexpected Negotiate response')
    assert bool(cookies)==cookie,(name,'cookie issue mismatch',h)
    print(f'PASS {name}: {" -> ".join(seq)}'+(f' (user={user})' if user is not None else ''),flush=True)
try:
    time.sleep(.4)
    anonymous=req()
    expect('initial anonymous challenge',anonymous,401)
    assert 'WWW-Authenticate: Negotiate' in anonymous[4] and anonymous[3]=='Kerberos login failed'
    assert 'WWW-Authenticate: Basic' not in anonymous[4]
    print('PASS upstream Basic fallback disabled by default',flush=True)
    first=req(gss=True)
    expect('real Kerberos GSS negotiation',first,200,'TestUser',True)
    assert 'Secure; HttpOnly; SameSite=Lax; Max-Age=' in first[4]
    assert 'Cache-Control: private, no-store' in first[4]
    assert re.search(r'WWW-Authenticate: Negotiate [A-Za-z0-9+/=]',first[4])
    assert '; Domain=' not in first[4]
    cookie=first[2][0]
    token=last_gss_header
    assert token, 'curl did not expose test-only Negotiate header'
    expect('replayed Kerberos AP-REQ rejected',req(authorization=token),403)
    resume=req(cookie=cookie)
    expect('cookie no Authorization',resume,200,'TestUser')
    worker=int(json.loads(resume[3])['worker'])
    os.kill(worker,signal.SIGQUIT);time.sleep(.4)
    resume=req(cookie=cookie)
    expect('different worker accepts existing cookie',resume,200,'TestUser')
    assert int(json.loads(resume[3])['worker'])!=worker
    for i in range(10):expect(f'independent TCP request {i+1}',req(cookie=cookie),200,'TestUser')
    expect('same scope internal redirect',req('/to-same',cookie=cookie),200,'TestUser')
    expect('different scope internal redirect',req('/to-different',cookie=cookie),401)
    expect('allow-list permitted',req('/allowed',cookie=cookie),200,'TestUser')
    expect('allow-list refused',req('/denied',cookie=cookie),403)
    expect('Kerberos principal refused, no cookie issued',req('/denied',gss=True),403)
    fallback=req('/fallback',cookie=cookie)
    expect('403 fallback redirect',fallback,302)
    assert 'Location: https://fallback.test/' in fallback[4]
    expect('session disabled location',req('/no-session',cookie=cookie),401)
    expect('session disabled Kerberos login',req('/no-session',gss=True),200,'TestUser')
    expect('different effective Negotiate principal',req('/different-principal',cookie=cookie),401)
    expect('equivalent fully qualified principal',req('/equivalent-principal',cookie=cookie),200,'TestUser')
    expect('equivalent short service name',req('/short-principal',cookie=cookie),200,'TestUser')
    expect('different mapping policy',req('/different-mapping',cookie=cookie),401)
    expect('unprotected direct request',req('/public',cookie=cookie),200,'')
    expect('satisfy any independent access',req('/other-access'),200,'')
    expect('different vhost',req(host='other.test',cookie=cookie),401)
    expect('different host alias',req(host='alias.test',cookie=cookie),401)
    expect('different TLS listener',req(port=18444,cookie=cookie),401)
    expect('cleartext cookie rejected',req(cookie=cookie,http=True),401)
    n=len(cookie)//2
    tampered=cookie[:n]+('B' if cookie[n]=='A' else 'A')+cookie[n+1:]
    expect('tampered cookie',req(cookie=tampered),401)
    expect('duplicate cookie',req(cookie=cookie+'; '+cookie),401)
    expect('duplicate Cookie headers',req(cookie=[cookie,cookie]),401)
    expect('malformed cookie',req(cookie='__Host-spnego-session=invalid%'),401)
    expect('explicit bad Negotiate overrides cookie',req(cookie=cookie,authorization='Negotiate YQ=='),403)
    p.send_signal(signal.SIGHUP);time.sleep(.5)
    expect('reload preserves cookie',req(cookie=cookie),200,'TestUser')
    path.write_text(conf.replace('auth_gss_authorized_principal TestUser;', 'auth_gss_authorized_principal Nobody;'))
    p.send_signal(signal.SIGHUP);time.sleep(.5)
    expect('changed allow-list takes effect on reload',req('/allowed',cookie=cookie),403)
    path.write_text(conf)
    p.send_signal(signal.SIGHUP);time.sleep(.5)
    expect('allow-list restored on reload',req('/allowed',cookie=cookie),200,'TestUser')
    # Fresh nginx master process (same key file) must also resume the session.
    p.terminate();p.wait(timeout=5)
    p=subprocess.Popen([str(NGINX),'-p',str(LAB),'-c',str(path)],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    time.sleep(.4)
    expect('restart preserves cookie',req(cookie=cookie),200,'TestUser')
    time.sleep(20)
    expect('expired cookie renegotiates',req(cookie=cookie),401)
    fresh=req(gss=True)
    expect('Kerberos renegotiation issues new session',fresh,200,'TestUser',True)
    key=LAB/'session.key';original=key.read_bytes()
    new=LAB/'new.key';new.write_bytes(os.urandom(32));new.chmod(0o600);new.replace(key)
    p.send_signal(signal.SIGHUP);time.sleep(.5)
    expect('old cookie invalid after key rotation',req(cookie=fresh[2][0]),401)
    key.write_bytes(original);key.chmod(0o600)
    p.send_signal(signal.SIGHUP);time.sleep(.5)
    # Verify session timeout is capped by the GSS context's lifetime.
    subprocess.run([str(LAB/'make_ticket'),'FILE:'+str(LAB/'service.keytab'),ENV['KRB5CCNAME'],'6','reuse-key'],env=ENV,check=True)
    short=req(gss=True)
    expect('short-lived Kerberos ticket authenticates',short,200,'TestUser',True)
    age=int(re.search(r'Max-Age=(\d+)',short[4]).group(1))
    assert 0 < age <= 7, ('incorrect lifetime cap',age)
    print(f'PASS GSS lifetime caps cookie age at {age} seconds',flush=True)
    time.sleep(8)
    expect('short-lived session expires',req(cookie=short[2][0]),401)

    def invalid(name, modified):
        invalid_conf=LAB/'invalid.conf'
        invalid_conf.write_text(modified)
        test=subprocess.run([str(NGINX),'-p',str(LAB),'-c',str(invalid_conf),'-t'],env=ENV,capture_output=True,text=True)
        assert test.returncode!=0,(name,'configuration should fail')
        print(f'PASS configuration rejects {name}',flush=True)
    invalid('Basic fallback with sessions',conf.replace('auth_gss_use_sessions on;','auth_gss_use_sessions on; auth_gss_allow_basic_fallback on;'))
    # Upstream permits ordinary Negotiate without a literal server_name or
    # pinned service name. Session mode still requires an explicit principal.
    unpinned=conf.replace('auth_gss_use_sessions on;', 'auth_gss_use_sessions off;').replace('auth_gss_service_name HTTP/app.test;', '').replace('server_name app.test alias.test;', 'server_name _;')
    unpinned_path=LAB/'unpinned.conf'
    unpinned_path.write_text(unpinned)
    check=subprocess.run([str(NGINX),'-p',str(LAB),'-c',str(unpinned_path),'-t'],env=ENV,capture_output=True,text=True)
    assert check.returncode==0,check.stderr
    print('PASS upstream permits unpinned Negotiate without literal server_name (sessions off)',flush=True)
    invalid('sessions without explicit service name',conf.replace('auth_gss_service_name HTTP/app.test;', ''))
    invalid('delegation with sessions',conf.replace('auth_gss_use_sessions on;','auth_gss_use_sessions on; auth_gss_delegate_credentials on;'))
    invalid('channel binding with sessions',conf.replace('auth_gss_use_sessions on;','auth_gss_use_sessions on; auth_gss_channel_binding server-end-point;'))
    invalid('timeout greater than 24 hours',conf.replace('auth_gss_session_timeout 20s;','auth_gss_session_timeout 25h;'))
    invalid('missing key',conf.replace(str(key),str(key)+'.missing'))
    key.chmod(0o644)
    invalid('world-readable key',conf)
    key.chmod(0o600)
    print('ALL SESSION TESTS PASSED',flush=True)
finally:
    if p.poll() is None:p.terminate();p.wait(timeout=5)
    backend.shutdown()
    tmp.cleanup()
