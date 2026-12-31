# Optional Kerberos session authentication

Baseline: stnoonan/spnego-http-auth-nginx-module commit
`69d84f70fd90986980e3c16f7d95e77aef248e04`. Tested against AlmaLinux nginx 1.20.1-32.el9.2.alma.2 sources.

Session authentication is implemented entirely within the SPNEGO module.
No nginx core or upstream application changes are required.

## Configuration

The feature is OFF by default. In the existing TLS Kerberos virtual host,
keep the existing `auth_gss`, keytab, explicit service name, local-name
mapping, and Basic fallback settings. Add only:

```nginx
auth_gss_use_sessions on;
auth_gss_session_key_file /etc/nginx/spnego-session.key;
auth_gss_session_timeout 1h;
```

The timeout defaults to one hour; allowed values are 1 second to 24 hours.
This is a fixed maximum lifetime, not a rolling idle timeout. The first
fresh, successful Negotiate login issues the cookie; subsequent valid-cookie
requests do not refresh or extend it. The cookie is additionally capped
by the remaining GSS context lifetime reported by MIT Kerberos. That
lifetime may include the Kerberos clock-skew allowance; it is not a promise
that the cookie expires at the raw service-ticket timestamp.

Create the session key as root once, in a root-controlled directory. The
file must be exactly 32 RANDOM BINARY bytes (not hexadecimal or base64),
a regular non-symlink file with no group/other access, owned by root or
the nginx master's effective user. A normal root-owned 0600 key works.
Do not reuse the keytab, a password, or a key used by a different service.

```bash
# Run once with the appropriate privileges. noclobber prevents accidental
# replacement of an existing key.
(umask 077; set -o noclobber; openssl rand 32 > /etc/nginx/spnego-session.key)
```

The master reads the key at configuration load and workers inherit it;
the nginx worker user does not need access to the file. Keep the key
stable for persistence across reloads and restarts. If you intentionally
replace the key, use a secure atomic file replacement followed by nginx
reload (or a full restart for immediate invalidation of old workers'
sessions). All cookies issued with the old key become invalid in workers
using the new key.

The feature requires MIT Kerberos with RFC 8009 AES256-CTS-HMAC-SHA384-192
support, a Unix nginx SSL or --with-compat build, the configured
`server_name`, an explicit service principal/name, and a Kerberos realm
(explicit or inferred from krb5.conf). It rejects session mode if Basic
fallback, credential delegation, constrained delegation or channel binding
are enabled. Cookie resume does not have fresh GSS credentials/channel
binding, so those features must not be silently weakened. Ordinary GSS
authentication remains available in locations where sessions are disabled.

A cookie is minted and consumed ONLY over an actual TLS nginx connection
(not in reliance on a forwarded HTTPS header). There is no dependency on
a particular browser, connection, worker, or upstream HTTP connection.

For a reverse proxy that passes the authenticated identity to a trusted
upstream application, an example location configuration is:

```nginx
auth_gss_allow_basic_fallback off;
auth_gss_map_to_local on;
proxy_set_header X-Authenticated-User $remote_user;
proxy_set_header Authorization "";
```

Adapt the identity header to the upstream application's requirements.
Locations with `auth_gss off` do not use sessions; other virtual hosts
can retain their existing authentication configuration.

## How authentication works

1. A client with no valid cookie follows the ORIGINAL Negotiate path,
   including 401 challenge, GSS acceptor/replay protection, local username
   mapping, authorized-principal checks, and mutual authentication response.
2. On a successful, authorized Kerberos login over TLS, the output filter
   issues an encrypted/authenticated `__Host-spnego-session` cookie with
   Path=/, Secure, HttpOnly, SameSite=Lax and bounded Max-Age. No Domain
   is set. The issuing response has additional Cache-Control:
   private, no-store.
3. A later request with no explicit Authorization header checks the
   cookie's canonical URL-safe base64 encoding, size, integrity, version,
   timestamps, scope, host, listener port, username and current principal
   allow-list. A valid cookie establishes the same mapped username in
   nginx's request and indexed `$remote_user` variable. No synthetic
   Basic Authorization header is generated for cookie authentication.
4. Absent, malformed, conflicting, expired, wrong-scope or tampered cookies
   fall through to the usual Negotiate challenge. An explicit Authorization
   header takes precedence over a cookie. A valid cookie whose principal
   is not authorized returns 403, rather than bypassing the location's
   access policy.
5. The existing internal-redirect login preservation rechecks cookie
   bytes, expiry, equivalent session key and effective auth configuration.
   A session-authenticated request cannot satisfy a protected destination
   with sessions disabled or different authentication settings.
   Other nginx access modules still determine their own authorization.

The session token is a stateless bearer credential. The cryptography uses
MIT Kerberos's existing krb5_c_encrypt/decrypt API with a dedicated random
AES256 key, the RFC 8009 AES256-CTS-HMAC-SHA384-192 encryption type and
application-data key usage. The payload (including final mapped username)
is confidential and integrity-protected; a random confounder is produced
by the Kerberos library. No additional library is linked. A worker keeps
a lazy crypto-only krb5 context for efficiency, not a user session store.

### Security and operational considerations

- A valid stolen cookie can be replayed until it expires; this is the
  deliberate bearer-session tradeoff. No IP binding, per-user server-side
  revocation database or sliding renewal is added. Use HTTPS throughout
  and keep TLS early data disabled (the nginx default).
- Directory account disablement, keytab changes and changes to external
  krb5.conf mapping rules are not instant invalidation of existing
  cookies. Choose a bounded duration appropriate for your environment.
  Rotate the dedicated session key to invalidate all outstanding cookies
  when required. Changes to the configured authorized-principal lists
  are enforced on subsequent requests.
- Treat the TLS-terminating nginx and the upstream application as trusted. The
  session cookie travels in the ordinary Cookie header (including to the
  upstream if forwarded). Do not log raw Cookie/Authorization headers or
  expose nginx debug logs. The module does not log cookie or key values.
- Keep keys distinct across independent trust boundaries. Sessions are
  bound to the configured virtual server name, effective pinned Negotiate service
  principal, Kerberos realm, keytab path, username mapping/format flags,
  actual normalized request host and local TLS port. A new key or a
  changed scope invalidates old cookies.
- No changes to the Kerberos directory, service accounts, keytabs or
  ticket caches are required. Keep Kerberos replay protection enabled.
- Logging out of an upstream application alone does not revoke a SPNEGO
  session. A new Kerberos login may happen automatically, as before.

## Build and deployment

For a dynamic module, use nginx sources and compatible build options
matching the target nginx binary. The feature does not require replacing
the nginx executable.

From the root of the matching nginx source tree, with the module source
checked out in the indicated subdirectory:

```bash
./configure --with-compat --add-dynamic-module=spnego-http-auth-nginx-module
make modules
```

Install the development prerequisites for the target nginx build,
including MIT Kerberos and the applicable regex development libraries.
The artifact is `objs/ngx_http_auth_spnego_module.so`. Use the target
distribution's build environment and compatible configure flags;
`--with-compat` alone does not guarantee compatibility across nginx versions
or distributions.

Keep a copy of the known-good module and config. Do not overwrite a
mapped .so in place. Build/install the candidate under a different
filename or replace atomically while nginx is stopped; enable only the
three new directives in the Kerberos vhost and test the selected module
with `nginx -t` before serving traffic. Restart nginx to guarantee that
the new module binary is loaded. Rollback is the original module,
original load_module path, and removal of the three session directives.
A config with sessions off still accepts the original authentication
workflow with the modified binary.

## Test harness

`tests/session/test_session.py` is a loopback-only integration test with
temporary files, self-signed TLS, a dummy HTTP backend, and a synthetic
short-lived Kerberos realm/service ticket. It requires Python 3, cc,
MIT Kerberos development libraries, openssl and curl with SPNEGO support.
It never uses a real KDC, directory user, production keytab or session key.
Its C fixture uses MIT's ticket-encoding routines for test ticket
generation only; those routines are not part of the production module
changes. Run the harness as an ordinary user in an isolated build
environment with TCP ports 18080, 18443 and 18444 free:

```bash
python3 tests/session/test_session.py /path/to/test/nginx /path/to/test/ngx_http_auth_spnego_module.so
```

The test nginx executable must be built with the same ABI as the module
and have SSL support. The loopback test build uses unmodified nginx core
sources and is not a production deployment artifact.

## Expected authentication and performance behavior

Without sessions, clients may receive repeated HTTP 401 challenges before
successful requests. After the initial SPNEGO login establishes a session,
valid cookies can authenticate subsequent requests without a new Negotiate
exchange. The mapped identity remains available in `$remote_user`. A 401
challenge can still occur on a fresh session, when the cookie expires, or
after invalidation. Measure performance in the target environment; the
module does not change upstream processing or buffering.
