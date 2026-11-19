Nginx module for HTTP SPNEGO auth
=================================

This module implements adds [SPNEGO](http://tools.ietf.org/html/rfc4178)
support to nginx(http://nginx.org).  It currently supports only Kerberos
authentication via [GSSAPI](http://en.wikipedia.org/wiki/GSSAPI)

Prerequisites
-------------

Authentication has been tested with (at least) the following:

* Nginx 1.2 through 1.15
* Internet Explorer 8 and above
* Firefox 10 and above
* Chrome 20 and above
* Curl 7.x (GSS-Negotiate), 7.x (SPNEGO/fbopenssl)

The underlying kerberos library used for these tests was MIT KRB5 v1.12.


Installation from source
------------------------

1. Download [nginx source](http://www.nginx.org/en/download.html)
1. Extract to a directory
1. Clone this module into the directory
1. Follow the [nginx install documentation](http://nginx.org/en/docs/install.html)
and pass an `--add-module` option to nginx configure to build the module into
the nginx binary:

    ./configure --add-module=spnego-http-auth-nginx-module

Alternatively, pass `--add-dynamic-module` to build it as a loadable module
(`ngx_http_auth_spnego_module.so`), which is then enabled with a
`load_module` directive in `nginx.conf`:

    ./configure --add-dynamic-module=spnego-http-auth-nginx-module

Note that if it isn't clear, you do need KRB5 (MIT or Heimdal) header files installed.  On Debian based distributions, including Ubuntu, this is the krb5-multidev, libkrb5-dev, heimdal-dev, or heimdal-multidev package depending on your environment.  On other Linux distributions, you want the development libraries that provide gssapi_krb5.h.

Installation from distro packages
---------------------------------

Binary packages are available from the following Linux distros:

* [Debian](https://packages.debian.org/libnginx-mod-http-auth-spnego) - `apt-get install libnginx-mod-http-auth-spnego`
* [Ubuntu](https://packages.ubuntu.com/libnginx-mod-http-auth-spnego) - `apt-get install libnginx-mod-http-auth-spnego`

Configuration reference
-----------------------

You can configure GSS authentication on a per-location and/or a global basis:

The following options are mandatory:
* `auth_gss`: on/off, for ease of unsecuring while leaving other options in
  the config file.

The following options are optional but commonly needed:
* `auth_gss_keytab`: absolute path to the keytab file containing service
  credentials. Defaults to `/etc/krb5.keytab`.
* `auth_gss_service_name`: service principal name to use when acquiring
  credentials.  When the server is accessed via a DNS CNAME, this should be
  set to the full `service/canonical-hostname` form (e.g.
  `HTTP/webserver01.example.com`) matching the keytab entry and the A/AAAA
  record, not the CNAME alias — Kerberos clients typically resolve CNAMEs
  before requesting a service ticket.

The following option should normally not be necessary:
* `auth_gss_realm`: Kerberos realm name. In most deployments this should not
  be set — the realm is negotiated automatically and misconfiguring it is a
  common source of authentication failures. If set, the realm is only included
  in the nginx variable `$remote_user` if it differs from this value.
  To override this behavior, set `auth_gss_format_full` to `on` in your
  configuration.

If you would like to authorize only a specific set of principals, you can use the
`auth_gss_authorized_principal` and/or `auth_gss_authorized_principal_regex` options
(multiple entries are supported, one per line):
* `auth_gss_authorized_principal`: a principal name as a string, e.g. `alice@EXAMPLE.COM`.
* `auth_gss_authorized_principal_regex`: a regex to match against, e.g.
  `^.*/admin@EXAMPLE.COM$`.

nginx takes `$remote_user` from the `Authorization` header and only supports
Basic credentials there.  After a successful login, this module therefore
replaces the header with a dummy one, containing the user name and the fixed
password `bogus_auth_gss_passwd`.  That header is what backends see, not the
client's Kerberos token or password.

If this module has not authenticated the user but another module admits the
request (e.g. with `satisfy any`), the client's own `Authorization` header is
passed on unchanged.  If it is a Basic header, backends also get the password
in it, and `$remote_user` is the user name in it, which this module has not
verified.

To keep the header from backends, add this to the location config (it does
not affect `$remote_user`):

    proxy_set_header Authorization "";      # for proxy_pass
    fastcgi_param   HTTP_AUTHORIZATION "";  # for fastcgi_pass

If you would like to enable GSS local name rules to rewrite usernames, you can
specify the `auth_gss_map_to_local` option.

Internal Redirects
------------------

Users stay authenticated when nginx passes a request on to another location
internally (for example with `index`, `try_files`, `error_page` or a named
location), as long as that location uses the same `auth_gss` settings.  Its
`auth_gss_authorized_principal` list still applies.  If the settings differ,
the user gets a 401: with basic authentication fallback enabled, the browser
prompts for a username and password.

Credential Delegation
---------------------

User credentials can be delegated to nginx using the `auth_gss_delegate_credentials`
directive. This directive will enable unconstrained delegation if the user chooses
to delegate their credentials. Constrained delegation (S4U2Proxy) can also be
enabled using the `auth_gss_constrained_delegation` directive together with the
`auth_gss_delegate_credentials` directive. The service principal's TGT is held
in memory (see Service Credential Cache).

    auth_gss_delegate_credentials on;
    auth_gss_constrained_delegation on;

The delegated credentials will be stored within the systems tmp directory. Once the
request is completed, the credentials file will be destroyed. The name of the credentials
file will be specified within the nginx variable `$krb5_cc_name`. Usage of the variable
can include passing it to a fcgi program using the `fastcgi_param` directive.

    fastcgi_param KRB5CCNAME $krb5_cc_name;

Constrained delegation is currently only supported using the negotiate authentication scheme
and has only been testing with MIT Kerberos (Use at your own risk if using Heimdal Kerberos).


Service Credential Cache
------------------------

Constrained delegation needs a TGT for the HTTP service principal.  The module
gets it with the key in the keytab and only keeps it in memory.

Each nginx worker has its own TGT for each service principal.  It gets one when
it first needs it, and a new one before the old one expires.  With typical
ticket lifetimes (24 h) and worker counts (4–16), the extra load on the KDC is
negligible.

**Security properties.**

* The module has no file for the TGT that could be read or stolen.  However, the
  user's credential that constrained delegation produces contains a copy of the
  TGT, because S4U2Proxy needs it.  A backend that gets this credential
  (`$krb5_cc_name`) therefore also gets the TGT.
* The worker's own copy disappears when it exits, e.g. after a restart or
  reload.
* A core dump of a worker process would contain the TGT.  nginx doesn't disable
  core dumps by itself; that depends on `worker_rlimit_core` and the settings
  of the system.

**Minimum-rights deployment.**

The HTTP keytab (default `/etc/krb5.keytab` or the path set by
`auth_gss_keytab`) contains nginx's long-term service key.  Any process that
can read it can impersonate the HTTP service principal indefinitely.  For
minimum rights:

* Run nginx workers and the backend application server (e.g. php-fpm,
  uwsgi) as **different users**, and set the keytab to be readable only by
  nginx's user or group (`chmod 0640`, `chown root:<nginx-group>`).
* Running both as the same uid (a common default) lets the backend read the
  keytab directly, defeating all other isolation measures.


Basic authentication fallback
-----------------------------

Basic authentication is off by default.  To let clients that can't use
Negotiate log in with a user name and password instead, enable it in the
config file:

    auth_gss_allow_basic_fallback on;

If you are using SPNEGO without SSL, it is recommended to leave it off, as the
password would be sent in plaintext.

These options affect the operation of basic authentication:
* `auth_gss_realm`: Kerberos realm name.  Basic authentication fallback
  requires either this to be set or a `default_realm` to be configured in
  `krb5.conf` (the latter being the recommended approach). If this is specified,
  the realm is only passed to the nginx variable `$remote_user` if it differs
  from this default.  To override this behavior, set `auth_gss_format_full` to
  `on` in your configuration.
* `auth_gss_force_realm`: Forcibly authenticate using the realm configured in
  `auth_gss_realm` or the system default realm if `auth_gss_realm` is not set.
  This will rewrite `$remote_user` if the client provided a different realm.  If
  `auth_gss_format_full` is not enabled, `$remote_user` will not include a realm
  even if one was specified by the client.
* The nginx core [`auth_delay`](https://nginx.org/en/docs/http/ngx_http_core_module.html#auth_delay)
  directive is honored when an incorrect username/password is provided.


Optional Authentication
-----------------------

The SPNEGO protocol always begins with a 401 challenge from the server.
Clients that lack Kerberos support, or choose not to authenticate, will
stop at that 401 and never make a second request.  The nginx
[`error_page`](https://nginx.org/en/docs/http/ngx_http_core_module.html#error_page)
directive can be used to serve meaningful content on that 401 response —
for instance, a login form provided by the same backend that handles
authenticated requests.  The backend receives the request with
`$remote_user` unset and can present a login form accordingly.

    location /app.php {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock;
        auth_gss on;
        # ... other auth_gss directives ...
        error_page 401 @unauthenticated;
    }

    location @unauthenticated {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$uri;
    }

Placing `error_page 401 @unauthenticated` in the `server` block rather
than in individual `location` blocks causes it to apply to all locations
that do not override it.


Channel Bindings
----------------

The `auth_gss_channel_binding` directive binds a Kerberos authentication
exchange to the TLS session it travels over, preventing a man-in-the-middle
attack where a valid Negotiate token is relayed to a different server. The
directive requires TLS; configuring it on a plain HTTP connection will cause
authentication to fail.

    auth_gss_channel_binding off;              # default – existing behaviour
    auth_gss_channel_binding server-end-point; # RFC 5929 – hash of server cert
    auth_gss_channel_binding exporter;         # RFC 9266 – TLS keying material (tech demo)

**`server-end-point`** ([RFC5929](https://www.rfc-editor.org/rfc/rfc5929.html))
hashes the server's TLS certificate. This is the only type supported by
mainstream clients (see the table below).

**`exporter`** ([RFC9266](https://www.rfc-editor.org/rfc/rfc9266.html)) derives
32 bytes from the TLS keying material. This type is provided for
experimentation only; do not use it in production.

### Client support

| Client          | Support | Notes |
|-----------------|---------|-------|
| curl            | **Yes** | curl ≥ 8.10.0 with OpenSSL (see [curl PR #13098](https://github.com/curl/curl/pull/13098)) and MIT Kerberos ≥ 1.19. |
| Firefox (Linux) | **No**  | See [Mozilla bug #563276](https://bugzilla.mozilla.org/show_bug.cgi?id=563276) |
| Chrome (Linux)  | **No**  | See the reference to `GSS_C_NO_CHANNEL_BINDINGS` in [the source](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/http/http_auth_gssapi_posix.cc). |
| Windows clients | **Yes** | IE, Edge, Chrome, Firefox, etc support this automatically via [SSPI](https://en.wikipedia.org/wiki/Security_Support_Provider_Interface). |

Because Firefox and Chrome on Linux do not support channel bindings, setting
`auth_gss_channel_binding server-end-point` will cause those browsers to fail.
Restrict this directive to deployments where all clients are known to have
proper support for channel bindings.


Troubleshooting
---------------

###
Check the logs.  If you see a mention of NTLM, your client is attempting to
connect using [NTLMSSP](http://en.wikipedia.org/wiki/NTLMSSP), which is
unsupported and insecure.

### Verify that you have an HTTP principal in your keytab ###

#### MIT Kerberos utilities ####

    $ KRB5_KTNAME=FILE:<path to your keytab> klist -k

or

    $ ktutil
    ktutil: read_kt <path to your keytab>
    ktutil: list

#### Heimdal Kerberos utilities ####

    $ ktutil -k <path to your keytab> list

### Obtain an HTTP principal

If you find that you do not have the HTTP service principal,
are running in an Active Directory environment,
and are bound to the domain such that Samba tools work properly

    $ env KRB5_KTNAME=FILE:<path to your keytab> net ads -P keytab add HTTP

If you are running in a different kerberos environment, you can likely run

    $ env KRB5_KTNAME=FILE:<path to your keytab> krb5_keytab HTTP

### Increase maximum allowed header size

In Active Directory environment, SPNEGO token in the Authorization header includes
PAC (Privilege Access Certificate) information, which includes all security groups
the user belongs to. This may cause the header to grow beyond default 8kB limit and
causes following error message:

    400 Bad Request
    Request Header Or Cookie Too Large

For performance reasons, best solution is to reduce the number of groups the user
belongs to. When this is impractical, you may also choose to increase the allowed
header size by explicitly setting the number and size of Nginx header buffers:

    large_client_header_buffers 8 32k;

Debugging
---------

The module prints all sort of debugging information if nginx is compiled with
the `--with-debug` option, and the `error_log` directive has a `debug` level.


NTLM
----

Note that the module does not support [NTLMSSP](http://en.wikipedia.org/wiki/NTLMSSP)
in Negotiate. NTLM, both v1 and v2, is an exploitable protocol and should be avoided
where possible.


Windows
-------

For Windows KDC/AD environments, see the documentation [here](README.Windows.md).


Help
----

If you're unable to figure things out, please feel free to open an
issue on Github and I'll do my best to help you.


Important changes
-----------------

### Unreleased

* **Breaking change**: `auth_gss_allow_basic_fallback` is now `off` by default.
  Clients that can't use Negotiate no longer get a password prompt, and Basic
  logins are refused.  To keep the old behaviour, set
  `auth_gss_allow_basic_fallback on;`.
* **Breaking change**: `auth_gss_service_ccache` and `auth_gss_zone_name` have
  been removed. The service TGT for constrained delegation is now held in
  memory.
