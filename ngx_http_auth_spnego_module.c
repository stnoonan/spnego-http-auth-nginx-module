/*
 * Copyright (C) 2009 Michal Kowalski <superflouos{at}gmail[dot]com>
 * Copyright (C) 2012-2013 Sean Timothy Noonan <stnoonan@obsolescence.net>
 * Copyright (C) 2013 Marcello Barnaba <vjt@openssl.it>
 * Copyright (C) 2013 Alexander Pyhalov <alp@sfedu.ru>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#if (NGX_WIN32) && defined(_MSC_VER)
/* nginx defines _OFF_T_DEFINED (for its own 64-bit off_t), which stops the
 * Windows SDK's <sys/types.h> from declaring _off_t. MIT Kerberos for
 * Windows' headers include <sys/stat.h>, which needs it. */
typedef long _off_t;
#endif

#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>
#include <krb5.h>
#include <stdbool.h>

#if (NGX_HTTP_SSL)
#include <ngx_event_openssl.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#endif

#define CCACHE_VARIABLE_NAME "krb5_cc_name"
#define SHM_ZONE_NAME "shm_zone"
#define RENEWAL_TIME 60

/* Session support uses the existing MIT Kerberos crypto dependency.
 * NGX_COMPAT includes the SSL connection pointer in a dynamic module built
 * without --with-http_ssl_module, as in the AlmaLinux module build. */
#if (NGX_HAVE_MIT_GSSAPI && (NGX_SSL || NGX_COMPAT) && !NGX_WIN32) \
    && defined(ENCTYPE_AES256_CTS_HMAC_SHA384_192)
#define SPNEGO_HAVE_SESSIONS 1
#define SPNEGO_SESSION_KEY_SIZE 32
#define SPNEGO_SESSION_ENCTYPE ENCTYPE_AES256_CTS_HMAC_SHA384_192
#define SPNEGO_SESSION_USAGE KRB5_KEYUSAGE_APP_DATA_ENCRYPT
#define SPNEGO_SESSION_COOKIE "__Host-spnego-session"
#define SPNEGO_SESSION_MAGIC "NGXSPNEGO1"
#define SPNEGO_SESSION_MAX_USER 512
#define SPNEGO_SESSION_MAX_SCOPE 1024
#define SPNEGO_SESSION_MAX_HOST 255
#define SPNEGO_SESSION_MAX_WIRE 2048
#define SPNEGO_SESSION_MAX_AGE 86400
#endif

/* Values for the auth_gss_channel_binding directive. */
#define NGX_HTTP_AUTH_SPNEGO_CB_OFF       0
#define NGX_HTTP_AUTH_SPNEGO_CB_SERVER_EP 1
#define NGX_HTTP_AUTH_SPNEGO_CB_EXPORTER  2

/* GSS_C_CHANNEL_BOUND_FLAG is absent in some GSSAPI implementations
 * (Heimdal < 8, MIT Kerberos for Windows 4.1). Without it we cannot
 * verify that channel binding was enforced by the GSS layer. */
#ifdef GSS_C_CHANNEL_BOUND_FLAG
#define NGX_HTTP_AUTH_SPNEGO_HAVE_CB_FLAG 1
#endif

/* Heimdal deprecates krb5_free_unparsed_name() in favour of krb5_xfree(). */
#if (NGX_HAVE_HEIMDAL_GSSAPI)
#define spnego_free_unparsed_name(ctx, s) krb5_xfree(s)
#else
#define spnego_free_unparsed_name(ctx, s) krb5_free_unparsed_name(ctx, s)
#endif

#define spnego_log_krb5_error(context, code)                                   \
    {                                                                          \
        const char *___kerror = krb5_get_error_message(context, code);         \
        /* Heimdal returns NULL when out of memory. %s can't print NULL. */    \
        if (___kerror != NULL) {                                               \
            spnego_debug2("Kerberos error: %d, %s", code, ___kerror);          \
            krb5_free_error_message(context, ___kerror);                       \
        } else {                                                               \
            spnego_debug1("Kerberos error: %d", code);                         \
        }                                                                      \
    }
#define spnego_error(code)                                                     \
    ret = code;                                                                \
    goto end
/* ngx_log_debugN() is an if statement without braces in a build with
 * --with-debug and nothing at all without it.  The wrapper makes every call
 * a single statement in both cases. */
#define spnego_debug0(msg)                                                     \
    do {                                                                       \
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, msg);        \
    } while (0)
#define spnego_debug1(msg, one)                                                \
    do {                                                                       \
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, msg, one);   \
    } while (0)
#define spnego_debug2(msg, one, two)                                           \
    do {                                                                       \
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, msg, one,    \
                       two);                                                   \
    } while (0)
#define spnego_debug3(msg, one, two, three)                                    \
    do {                                                                       \
        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, msg, one,    \
                       two, three);                                            \
    } while (0)
#define spnego_log_error(fmt, ...)                                             \
    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, fmt, ##__VA_ARGS__)

/* Module handler */
static ngx_int_t ngx_http_auth_spnego_handler(ngx_http_request_t *);

static void *ngx_http_auth_spnego_create_loc_conf(ngx_conf_t *);
static char *ngx_http_auth_spnego_merge_loc_conf(ngx_conf_t *, void *, void *);
static ngx_int_t ngx_http_auth_spnego_init(ngx_conf_t *);
static u_char *ngx_http_auth_spnego_realm_from_str(ngx_str_t, size_t *);

#if (NGX_PCRE)
static char *ngx_conf_set_regex_array_slot(ngx_conf_t *cf, ngx_command_t *cmd,
                                           void *conf);
#endif

ngx_int_t ngx_http_auth_spnego_set_bogus_authorization(ngx_http_request_t *r);
static ngx_int_t ngx_http_auth_spnego_header_filter(ngx_http_request_t *r);
static ngx_int_t ngx_http_auth_spnego_add_www_authenticate(ngx_http_request_t *r,
                                                            ngx_str_t *value,
                                                            ngx_uint_t hash);

/* The major status is the GSSAPI error, the minor status has the details
 * from the mechanism. */
static const char *get_gss_error(ngx_pool_t *p, OM_uint32 major_status,
                                 OM_uint32 minor_status, char *prefix) {
    OM_uint32 maj_stat, min_stat;
    OM_uint32 msg_ctx;
    OM_uint32 status[2] = {major_status, minor_status};
    int type[2] = {GSS_C_GSS_CODE, GSS_C_MECH_CODE};
    gss_buffer_desc status_string;
    char buf[1024];
    size_t len;
    ngx_str_t str;
    ngx_uint_t i;
    const char *message;
    ngx_snprintf((u_char *)buf, sizeof(buf), "%s:%Z", prefix);
    len = ngx_strlen(buf);
    for (i = 0; i < 2; i++) {
        msg_ctx = 0;
        do {
            maj_stat = gss_display_status(&min_stat, status[i], type[i],
                                          GSS_C_NO_OID, &msg_ctx,
                                          &status_string);
            /* A failed lookup returns no text, and %*s can't copy from NULL. */
            if (GSS_ERROR(maj_stat)) {
                gss_release_buffer(&min_stat, &status_string);
                break;
            }
            if (sizeof(buf) > len + status_string.length + 3) {
                ngx_snprintf((u_char *)buf + len, sizeof(buf) - len, " %*s:%Z",
                             status_string.length, status_string.value);
                len += (status_string.length + 2);
            }
            gss_release_buffer(&min_stat, &status_string);
        } while (msg_ctx != 0);
    }

    str.len = len + 1; /* includes '\0' */
    str.data = (u_char *)buf;
    message = (char *)ngx_pstrdup(p, &str);
    /* If the copy fails, log the prefix rather than a NULL string. */
    if (message == NULL)
        message = prefix;
    return message;
}

static ngx_http_output_header_filter_pt ngx_http_next_header_filter;

typedef enum { TYPE_KRB5_CREDS, TYPE_GSS_CRED_ID_T } creds_type;

typedef struct {
    void *data;
    creds_type type;
} creds_info;

/* per request */
typedef struct {
    ngx_str_t token;             /* decoded Negotiate token */
    ngx_int_t head;              /* non-zero flag if headers set */
    ngx_int_t ret;               /* current return code */
    ngx_str_t token_out_b64;     /* base64 encoded output token */
    ngx_str_t user;              /* authenticated username */
    ngx_str_t authorization_set; /* copy of the header value after login */
    ngx_str_t ccache;            /* delegated cache name, kept across refusals */
    ngx_flag_t session_authenticated; /* login came from a validated cookie */
    ngx_str_t session_cookie;     /* original cookie bytes for redirect checks */
    uint64_t session_issued;
    uint64_t session_expires;     /* fixed expiry, bounded by GSS lifetime */
    ngx_uint_t redirected;       /* the saved login reached another access check */
    ngx_uint_t uri_changes;      /* r->uri_changes when saved or last reused */
    ngx_table_elt_t *challenge;  /* challenge kept across redirects */
    ngx_str_t challenge_value;   /* detects a reused header list entry */
    struct ngx_http_auth_spnego_loc_conf_s *alcf; /* NULL discards the login */
} ngx_http_auth_spnego_ctx_t;

typedef struct ngx_http_auth_spnego_loc_conf_s {
    ngx_flag_t protect;               /* auth_gss on/off */
    ngx_str_t realm;                  /* Kerberos realm */
    ngx_str_t keytab;                 /* keytab path (config value) */
    char *keytab_path;                /* keytab path */
    char *keytab_prefix_path;         /* "FILE:"-prefixed keytab path */
    ngx_str_t service_ccache;         /* ccache path for service TGT */
    char *service_ccache_prefix_path; /* "FILE:"-prefixed ccache path */
    ngx_str_t srvcname;               /* service principal name override */
    char *service_principal;          /* fully-qualified service principal */
    char *negotiate_principal;        /* the one Negotiate must use, or NULL */
    ngx_str_t shm_zone_name;          /* shared memory zone for cross-worker mutex */
    ngx_shm_zone_t *shm_zone;          /* shared memory zone handle */
    ngx_flag_t fqun;                  /* include @realm in $remote_user */
    ngx_flag_t force_realm;           /* strip/replace principal's realm */
    ngx_flag_t allow_basic;           /* allow Basic auth fallback */
    ngx_array_t *auth_princs;         /* authorized principals */
#if (NGX_PCRE)
    ngx_array_t *auth_princs_regex;   /* regexes matching authorized principals */
#endif
    ngx_flag_t map_to_local;          /* map principal to local name via gss_localname() */
    ngx_flag_t delegate_credentials;  /* enable credential delegation */
    ngx_flag_t constrained_delegation; /* use S4U2Proxy constrained delegation */
    ngx_uint_t channel_binding;       /* NGX_HTTP_AUTH_SPNEGO_CB_* */
    ngx_flag_t use_sessions;           /* opt-in Kerberos session cookies */
    ngx_str_t session_key_file;        /* dedicated 32-byte random key */
    time_t session_timeout;
#if (SPNEGO_HAVE_SESSIONS)
    u_char *session_key;
    ngx_str_t session_scope;           /* authentication configuration binding */
#endif
} ngx_http_auth_spnego_loc_conf_t;

static void ngx_http_auth_spnego_strip_realm(ngx_http_request_t *,
                                             ngx_http_auth_spnego_loc_conf_t *);
static bool ngx_http_auth_spnego_same_authorization(ngx_http_request_t *,
                                                    ngx_http_auth_spnego_ctx_t *);
static bool ngx_http_auth_spnego_same_auth(ngx_http_auth_spnego_ctx_t *,
                                          ngx_http_auth_spnego_loc_conf_t *);
static ngx_http_auth_spnego_ctx_t *
ngx_http_auth_spnego_get_ctx(ngx_http_request_t *);
static ngx_http_auth_spnego_ctx_t *
ngx_http_auth_spnego_saved_ccache(ngx_http_request_t *);
static bool ngx_spnego_authorized_principal(ngx_http_request_t *, ngx_str_t *,
                                            ngx_http_auth_spnego_loc_conf_t *);

#if (SPNEGO_HAVE_SESSIONS)
static void ngx_http_auth_spnego_issue_session(ngx_http_request_t *,
    ngx_http_auth_spnego_ctx_t *, ngx_http_auth_spnego_loc_conf_t *);
static ngx_int_t ngx_http_auth_spnego_find_session(ngx_http_request_t *,
                                                   ngx_str_t *);
static void ngx_http_auth_spnego_session_exit_process(ngx_cycle_t *);
#endif

#define SPNEGO_NGX_CONF_FLAGS                                                  \
    NGX_HTTP_MAIN_CONF                                                         \
    | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LMT_CONF | NGX_CONF_FLAG

static const ngx_conf_enum_t ngx_http_auth_spnego_cb[] = {
    { ngx_string("off"),              NGX_HTTP_AUTH_SPNEGO_CB_OFF },
#if (NGX_HTTP_SSL)
    { ngx_string("server-end-point"), NGX_HTTP_AUTH_SPNEGO_CB_SERVER_EP },
    { ngx_string("exporter"),         NGX_HTTP_AUTH_SPNEGO_CB_EXPORTER },
#endif
    { ngx_null_string, 0 }
};

/* Module Directives */
static ngx_command_t ngx_http_auth_spnego_commands[] = {
    {ngx_string("auth_gss"), SPNEGO_NGX_CONF_FLAGS, ngx_conf_set_flag_slot,
     NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, protect), NULL},

    {ngx_string("auth_gss_zone_name"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, shm_zone_name), NULL},

    {ngx_string("auth_gss_realm"), SPNEGO_NGX_CONF_FLAGS, ngx_conf_set_str_slot,
     NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_auth_spnego_loc_conf_t, realm),
     NULL},

    {ngx_string("auth_gss_keytab"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, keytab), NULL},

    {ngx_string("auth_gss_service_ccache"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, service_ccache), NULL},

    {ngx_string("auth_gss_service_name"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, srvcname), NULL},

    {ngx_string("auth_gss_format_full"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, fqun), NULL},

    {ngx_string("auth_gss_force_realm"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, force_realm), NULL},

    {ngx_string("auth_gss_allow_basic_fallback"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, allow_basic), NULL},

    {ngx_string("auth_gss_authorized_principal"),
     SPNEGO_NGX_CONF_FLAGS | NGX_CONF_1MORE, ngx_conf_set_str_array_slot,
     NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, auth_princs), NULL},
#if (NGX_PCRE)
    {ngx_string("auth_gss_authorized_principal_regex"),
     SPNEGO_NGX_CONF_FLAGS | NGX_CONF_1MORE, ngx_conf_set_regex_array_slot,
     NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, auth_princs_regex), NULL},
#endif
    {ngx_string("auth_gss_map_to_local"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, map_to_local), NULL},

    {ngx_string("auth_gss_delegate_credentials"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, delegate_credentials), NULL},

    {ngx_string("auth_gss_constrained_delegation"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, constrained_delegation), NULL},

    {ngx_string("auth_gss_channel_binding"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF
         | NGX_HTTP_LMT_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_enum_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, channel_binding),
     (void *) &ngx_http_auth_spnego_cb},

    {ngx_string("auth_gss_use_sessions"), SPNEGO_NGX_CONF_FLAGS,
     ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, use_sessions), NULL},

    {ngx_string("auth_gss_session_key_file"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF
         | NGX_CONF_TAKE1,
     ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, session_key_file), NULL},

    {ngx_string("auth_gss_session_timeout"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF
         | NGX_CONF_TAKE1,
     ngx_conf_set_sec_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_auth_spnego_loc_conf_t, session_timeout), NULL},

    ngx_null_command};

/* Module Context */
static ngx_http_module_t ngx_http_auth_spnego_module_ctx = {
    NULL,                      /* preconf */
    ngx_http_auth_spnego_init, /* postconf */
    NULL,                      /* create main conf (defaults) */
    NULL,                      /* init main conf (what's in nginx.conf) */
    NULL,                      /* create server conf */
    NULL,                      /* merge with main */

    ngx_http_auth_spnego_create_loc_conf, /* create location conf */
    ngx_http_auth_spnego_merge_loc_conf,  /* merge with server */
};

/* Module Definition */
ngx_module_t ngx_http_auth_spnego_module = {
    /* ngx_uint_t ctx_index, index, spare{0-3}, version; */
    NGX_MODULE_V1,                    /* 0, 0, 0, 0, 0, 0, 1 */
    &ngx_http_auth_spnego_module_ctx, /* void *ctx */
    ngx_http_auth_spnego_commands,    /* ngx_command_t *commands */
    NGX_HTTP_MODULE,                  /* ngx_uint_t type = 0x50545448 */
    NULL,                  /* ngx_int_t (*init_master)(ngx_log_t *log) */
    NULL,                  /* ngx_int_t (*init_module)(ngx_cycle_t *cycle) */
    NULL,                  /* ngx_int_t (*init_process)(ngx_cycle_t *cycle) */
    NULL,                  /* ngx_int_t (*init_thread)(ngx_cycle_t *cycle) */
    NULL,                  /* void (*exit_thread)(ngx_cycle_t *cycle) */
#if (SPNEGO_HAVE_SESSIONS)
    ngx_http_auth_spnego_session_exit_process,
#else
    NULL,                  /* void (*exit_process)(ngx_cycle_t *cycle) */
#endif
    NULL,                  /* void (*exit_master)(ngx_cycle_t *cycle) */
    NGX_MODULE_V1_PADDING, /* 0, 0, 0, 0, 0, 0, 0, 0 */
    /* uintptr_t spare_hook{0-7}; */
};

#if (NGX_PCRE)
static char *ngx_conf_set_regex_array_slot(ngx_conf_t *cf, ngx_command_t *cmd,
                                           void *conf) {
    char *p = conf;
    u_char errstr[NGX_MAX_CONF_ERRSTR];
    ngx_str_t *value;
    ngx_regex_elt_t *re;
    ngx_regex_compile_t rc;
    ngx_array_t **a;
    ngx_conf_post_t *post;

    a = (ngx_array_t **)(p + cmd->offset);

    if (*a == NGX_CONF_UNSET_PTR) {
        *a = ngx_array_create(cf->pool, 4, sizeof(ngx_regex_elt_t));
        if (*a == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    re = ngx_array_push(*a);
    if (re == NULL) {
        return NGX_CONF_ERROR;
    }

    value = cf->args->elts;

    ngx_memzero(&rc, sizeof(ngx_regex_compile_t));

    rc.pattern = value[1];
    rc.pool = cf->pool;
    rc.err.len = NGX_MAX_CONF_ERRSTR;
    rc.err.data = errstr;

    if (ngx_regex_compile(&rc) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    re->regex = rc.regex;
    re->name = value[1].data;

    if (cmd->post) {
        post = cmd->post;
        return post->post_handler(cf, post, re);
    }

    return NGX_CONF_OK;
}
#endif

static void *ngx_http_auth_spnego_create_loc_conf(ngx_conf_t *cf) {
    ngx_http_auth_spnego_loc_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_spnego_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->protect = NGX_CONF_UNSET;
    conf->fqun = NGX_CONF_UNSET;
    conf->force_realm = NGX_CONF_UNSET;
    conf->allow_basic = NGX_CONF_UNSET;
    conf->auth_princs = NGX_CONF_UNSET_PTR;
#if (NGX_PCRE)
    conf->auth_princs_regex = NGX_CONF_UNSET_PTR;
#endif
    conf->map_to_local = NGX_CONF_UNSET;
    conf->delegate_credentials = NGX_CONF_UNSET;
    conf->constrained_delegation = NGX_CONF_UNSET;
    conf->channel_binding = NGX_CONF_UNSET_UINT;
    conf->use_sessions = NGX_CONF_UNSET;
    conf->session_timeout = NGX_CONF_UNSET;

    return conf;
}

static ngx_int_t ngx_http_auth_spnego_init_shm_zone(ngx_shm_zone_t *zone,
                                                    void *data) {
    if (data) {
        zone->data = data;
        return NGX_OK;
    }

    zone->data = zone->shm.addr;
    return NGX_OK;
}

static ngx_int_t ngx_http_auth_spnego_create_shm_zone(
    ngx_conf_t *cf, ngx_http_auth_spnego_loc_conf_t *conf) {
    ngx_shm_zone_t *shm_zone;

    shm_zone = ngx_shared_memory_add(cf, &conf->shm_zone_name, 65536,
                                     &ngx_http_auth_spnego_module);
    if (shm_zone == NULL) {
        return NGX_ERROR;
    }

    shm_zone->init = ngx_http_auth_spnego_init_shm_zone;
    conf->shm_zone = shm_zone;

    return NGX_OK;
}

/*
 * Determine whether a server block's first server_name is a single
 * concrete hostname (such as "www.example.com") suitable for building a
 * Kerberos service principal (such as "HTTP/www.example.com"). The module
 * needs a real hostname when auth_gss_service_name specifies only a
 * service (such as "HTTP"), or when auth_gss_service_name is omitted and
 * auth_gss_constrained_delegation is on.
 *
 * These are rejected:
 *
 *   (1) Regular expressions (starting with "~"): these match a pattern of
 *       names rather than one host.
 *   (2) Missing or empty names (an omitted server_name or ""): no
 *       hostname was configured.
 *   (3) Asterisk wildcards (such as "*.example.com" or "www.example.*"):
 *       these match multiple hosts rather than a single hostname.
 *   (4) The catch-all "_": a placeholder commonly used for default
 *       servers rather than a real hostname.
 *
 * A leading dot (such as ".example.com") is accepted. Nginx strips it, which
 * leaves the hostname "example.com".
 */
static bool
ngx_http_auth_spnego_server_name_is_hostname(
    ngx_http_core_srv_conf_t *cscf) {
    ngx_str_t name = cscf->server_name;

    if (!name.len)
        return false;
    if (name.data[0] == '~')
        return false;
    if (ngx_strlchr(name.data, name.data + name.len, '*') != NULL)
        return false;
    if (name.len == 1 && name.data[0] == '_')
        return false;

    return true;
}

/*
 * Check whether a configuration block explicitly declares any directive
 * that can trigger or change a startup warning: auth_gss,
 * auth_gss_service_name, auth_gss_allow_basic_fallback, or
 * auth_gss_constrained_delegation.
 *
 * During startup, nginx merges every location block with its enclosing
 * block, copying down any settings the child did not specify. Without
 * this check, a single misconfiguration at a parent level would repeat
 * the same warning for every child location that merely inherited it.
 * Restricting warnings to blocks that set one of these directives
 * themselves avoids duplicate noise while still warning whenever a
 * block introduces or alters a problematic combination.
 *
 * This must be checked before merging with the parent configuration:
 * once merged, inherited values are indistinguishable from values
 * written directly in the block.
 */
static bool
ngx_http_auth_spnego_sets_warning_directive(
    ngx_http_auth_spnego_loc_conf_t *conf) {
    if (conf->protect != NGX_CONF_UNSET)
        return true;
    if (conf->srvcname.data != NULL)
        return true;
    if (conf->allow_basic != NGX_CONF_UNSET)
        return true;

    return conf->constrained_delegation != NGX_CONF_UNSET;
}

#if (SPNEGO_HAVE_SESSIONS)
/* A worker's request handlers execute serially in its event loop. Reuse
 * the crypto-only context to avoid parsing krb5.conf on each cookie hit.
 * It holds no GSS contexts, client credentials, or session records. */
static krb5_context spnego_session_crypto_context;

static krb5_context
ngx_http_auth_spnego_session_context(void) {
    if (spnego_session_crypto_context == NULL) {
        krb5_context kctx = NULL;
        if (krb5_init_context(&kctx) != 0) {
            return NULL;
        }
        spnego_session_crypto_context = kctx;
    }
    return spnego_session_crypto_context;
}

static void
ngx_http_auth_spnego_session_exit_process(ngx_cycle_t *cycle) {
    if (spnego_session_crypto_context != NULL) {
        krb5_free_context(spnego_session_crypto_context);
        spnego_session_crypto_context = NULL;
    }
}

static void
ngx_http_auth_spnego_session_wipe_key(void *data) {
    size_t i;
    for (i = 0; i < SPNEGO_SESSION_KEY_SIZE; i++) {
        ((volatile u_char *)data)[i] = 0;
    }
}

/* Read a dedicated random key once in the configuration/master process.
 * Never use a Kerberos service key or place secrets in nginx.conf. */
static ngx_int_t
ngx_http_auth_spnego_session_load_key(ngx_conf_t *cf,
                                      ngx_http_auth_spnego_loc_conf_t *conf) {
    ngx_fd_t fd;
    ngx_file_info_t st;
    ssize_t n;
    size_t used = 0;
    u_char key[SPNEGO_SESSION_KEY_SIZE + 1];
    ngx_int_t rc = NGX_ERROR;
    ngx_pool_cleanup_t *cleanup;

    fd = ngx_open_file(conf->session_key_file.data,
                       NGX_FILE_RDONLY | O_NOFOLLOW | O_NONBLOCK,
                       NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           "auth_gss_session_key_file: cannot open %V",
                           &conf->session_key_file);
        return NGX_ERROR;
    }

    if (ngx_fd_info(fd, &st) == -1 || !ngx_is_file(&st)
        || (st.st_uid != 0 && st.st_uid != geteuid())
        || (st.st_mode & 077) != 0
        || st.st_size != SPNEGO_SESSION_KEY_SIZE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_gss_session_key_file must be a regular "
                           "32-byte file, owned by root or the nginx master "
                           "user, with no group or other access");
        goto done;
    }

    while (used < sizeof(key)) {
        n = ngx_read_fd(fd, key + used, sizeof(key) - used);
        if (n == -1 && ngx_errno == NGX_EINTR) {
            continue;
        }
        if (n < 0) {
            goto done;
        }
        if (n == 0) {
            break;
        }
        used += (size_t)n;
    }
    if (used != SPNEGO_SESSION_KEY_SIZE) {
        goto done;
    }

    conf->session_key = ngx_pnalloc(cf->pool, SPNEGO_SESSION_KEY_SIZE);
    cleanup = ngx_pool_cleanup_add(cf->pool, 0);
    if (conf->session_key != NULL && cleanup != NULL) {
        ngx_memcpy(conf->session_key, key, SPNEGO_SESSION_KEY_SIZE);
        cleanup->data = conf->session_key;
        cleanup->handler = ngx_http_auth_spnego_session_wipe_key;
        rc = NGX_OK;
    }

done:
    /* The volatile stores keep this temporary key out of dead-store
     * elimination without requiring a new libc symbol. */
    for (used = 0; used < sizeof(key); used++) {
        ((volatile u_char *)key)[used] = 0;
    }
    ngx_close_file(fd);
    return rc;
}

/* Bind cookies to the virtual server and the exact effective identity
 * configuration. The principal allow-list is intentionally checked again
 * on every request, including when administrators change it on reload. */
static ngx_int_t
ngx_http_auth_spnego_session_config(ngx_conf_t *cf,
                                    ngx_http_auth_spnego_loc_conf_t *prev,
                                    ngx_http_auth_spnego_loc_conf_t *conf) {
    ngx_http_core_srv_conf_t *cscf =
        ((ngx_http_conf_ctx_t *)cf->ctx)
            ->srv_conf[ngx_http_core_module.ctx_index];
    ngx_str_t service;
    ngx_str_t remote_user = ngx_string("remote_user");
    u_char *p;

    if (conf->session_key_file.len == 0
        || !conf->srvcname.len || !conf->negotiate_principal
        || !cscf->server_name.len || !conf->realm.len
        || conf->allow_basic || conf->delegate_credentials
        || conf->constrained_delegation
        || conf->channel_binding != NGX_HTTP_AUTH_SPNEGO_CB_OFF
        || conf->session_timeout <= 0
        || conf->session_timeout > SPNEGO_SESSION_MAX_AGE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_gss_use_sessions requires a key file, "
                           "server_name, explicit service name, realm, "
                           "Basic fallback off, delegation off, channel "
                           "binding off, and timeout between 1s and 24h");
        return NGX_ERROR;
    }
    if (!krb5_c_valid_enctype(SPNEGO_SESSION_ENCTYPE)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_gss_use_sessions: Kerberos AES256-SHA384 "
                           "enctype is unavailable");
        return NGX_ERROR;
    }

    /* nginx's remote_user getter assumes a Basic Authorization header.
     * Register indexed storage so a cookie login can supply the validated
     * identity directly, without synthesizing Basic credentials. */
    if (ngx_http_get_variable_index(cf, &remote_user) == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (ngx_conf_full_name(cf->cycle, &conf->session_key_file, 1) != NGX_OK) {
        return NGX_ERROR;
    }
    if (prev->session_key != NULL
        && prev->session_key_file.len == conf->session_key_file.len
        && ngx_memcmp(prev->session_key_file.data, conf->session_key_file.data,
                      conf->session_key_file.len) == 0) {
        conf->session_key = prev->session_key;
    } else if (ngx_http_auth_spnego_session_load_key(cf, conf) != NGX_OK) {
        return NGX_ERROR;
    }

    service.data = (u_char *)conf->negotiate_principal;
    service.len = ngx_strlen(service.data);
    conf->session_scope.len = cscf->server_name.len + service.len
                              + conf->realm.len + conf->keytab.len + 6;
    if (conf->session_scope.len > SPNEGO_SESSION_MAX_SCOPE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_gss_use_sessions: configuration scope too long");
        return NGX_ERROR;
    }
    conf->session_scope.data = ngx_pnalloc(cf->pool, conf->session_scope.len);
    if (conf->session_scope.data == NULL) {
        return NGX_ERROR;
    }
    p = ngx_snprintf(conf->session_scope.data, conf->session_scope.len,
                     "%V%Z%V%Z%V%Z%V%Z", &cscf->server_name, &service,
                     &conf->realm, &conf->keytab);
    *p++ = (u_char)conf->fqun;
    *p = (u_char)conf->map_to_local;
    return NGX_OK;
}
#endif

static char *ngx_http_auth_spnego_merge_loc_conf(ngx_conf_t *cf, void *parent,
                                                 void *child) {
    ngx_http_auth_spnego_loc_conf_t *prev = parent;
    ngx_http_auth_spnego_loc_conf_t *conf = child;
    ngx_str_t host = ngx_null_string;
    bool has_host = false;
    bool short_service_name = false;
    bool check_warnings = ngx_http_auth_spnego_sets_warning_directive(conf);

    /* "off" by default */
    ngx_conf_merge_off_value(conf->protect, prev->protect, 0);
    ngx_conf_merge_str_value(conf->shm_zone_name, prev->shm_zone_name,
                             SHM_ZONE_NAME);

    if (conf->protect != 0) {
        if (ngx_http_auth_spnego_create_shm_zone(cf, conf) != NGX_OK) {
            ngx_conf_log_error(
                NGX_LOG_INFO, cf, 0,
                "auth_spnego: failed to create shared memory zone");
            return NGX_CONF_ERROR;
        }
    }

    ngx_conf_merge_str_value(conf->realm, prev->realm, "");
    ngx_conf_merge_str_value(conf->keytab, prev->keytab, "/etc/krb5.keytab");

    conf->keytab_prefix_path = ngx_pnalloc(cf->pool,
                                            sizeof("FILE:") + conf->keytab.len);
    if (conf->keytab_prefix_path == NULL)
        return NGX_CONF_ERROR;
    ngx_snprintf((u_char *)conf->keytab_prefix_path,
                 sizeof("FILE:") + conf->keytab.len,
                 "FILE:%V%Z", &conf->keytab);
    conf->keytab_path = conf->keytab_prefix_path + (sizeof("FILE:") - 1);

    ngx_conf_merge_str_value(conf->service_ccache, prev->service_ccache, "");

    if (conf->service_ccache.len) {
        conf->service_ccache_prefix_path =
            ngx_pnalloc(cf->pool, sizeof("FILE:") + conf->service_ccache.len);
        if (conf->service_ccache_prefix_path == NULL)
            return NGX_CONF_ERROR;
        ngx_snprintf((u_char *)conf->service_ccache_prefix_path,
                     sizeof("FILE:") + conf->service_ccache.len,
                     "FILE:%V%Z", &conf->service_ccache);
    }

    ngx_conf_merge_str_value(conf->srvcname, prev->srvcname, "");

    ngx_conf_merge_off_value(conf->fqun, prev->fqun, 0);
    ngx_conf_merge_off_value(conf->force_realm, prev->force_realm, 0);
    ngx_conf_merge_off_value(conf->allow_basic, prev->allow_basic, 0);

    if (conf->protect && !conf->realm.len) {
        krb5_context kctx;
        char *defrealm = NULL;

        if (krb5_init_context(&kctx) != 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_spnego: krb5_init_context() failed");
            return NGX_CONF_ERROR;
        }
        if (krb5_get_default_realm(kctx, &defrealm) == 0) {
            size_t rlen = ngx_strlen(defrealm);
            u_char *rdata = ngx_palloc(cf->pool, rlen + 1);
            if (rdata == NULL) {
                krb5_free_default_realm(kctx, defrealm);
                krb5_free_context(kctx);
                return NGX_CONF_ERROR;
            }
            ngx_cpystrn(rdata, (u_char *)defrealm, rlen + 1);
            conf->realm.data = rdata;
            conf->realm.len = rlen;
            krb5_free_default_realm(kctx, defrealm);
        }
        krb5_free_context(kctx);
    }

    if (conf->protect && !conf->realm.len && conf->allow_basic) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_gss_allow_basic_fallback requires "
                           "auth_gss_realm or a default_realm in krb5.conf");
        return NGX_CONF_ERROR;
    }

    /* An explicit realm makes the configured service name complete. */
    if (conf->protect
        && ngx_http_auth_spnego_realm_from_str(conf->srvcname, NULL)) {
        conf->service_principal = (char *)conf->srvcname.data;
    } else if (conf->protect) {
        ngx_http_core_srv_conf_t *cscf =
            ((ngx_http_conf_ctx_t *)cf->ctx)
                ->srv_conf[ngx_http_core_module.ctx_index];

        host = cscf->server_name;
        has_host = ngx_http_auth_spnego_server_name_is_hostname(cscf);
        short_service_name = conf->srvcname.len
                             && ngx_strchr(conf->srvcname.data, '/') == NULL;

        /* The http block's own settings are never merged, so they are never
         * tested for warnings. A server that takes all of its auth_gss
         * options from the http block sets none itself, so every server's
         * settings are tested. Merging sets keytab_prefix_path, so a parent
         * without it is the http block. */
        if (prev->keytab_prefix_path == NULL)
            check_warnings = true;
    }

    if (conf->service_principal == NULL
        && conf->protect && (conf->srvcname.len || conf->allow_basic)) {
        ngx_str_t svc = conf->srvcname;
        bool has_slash;
        size_t len;

        if (!svc.len) {
            ngx_str_set(&svc, "HTTP");
        }

        has_slash = ngx_strchr(svc.data, '/') != NULL;

        len = svc.len
              + (has_slash ? 0 : 1 + host.len)
              + (conf->realm.len ? conf->realm.len + 2 : 1);
        conf->service_principal = ngx_palloc(cf->pool, len);
        if (conf->service_principal == NULL)
            return NGX_CONF_ERROR;

        if (has_slash && conf->realm.len)
            ngx_snprintf((u_char *)conf->service_principal, len,
                         "%V@%V%Z", &svc, &conf->realm);
        else if (has_slash)
            ngx_snprintf((u_char *)conf->service_principal, len,
                         "%V%Z", &svc);
        else if (conf->realm.len)
            ngx_snprintf((u_char *)conf->service_principal, len,
                         "%V/%V@%V%Z", &svc, &host, &conf->realm);
        else
            ngx_snprintf((u_char *)conf->service_principal, len,
                         "%V/%V%Z", &svc, &host);
    }

    ngx_conf_merge_ptr_value(conf->auth_princs, prev->auth_princs,
                             NGX_CONF_UNSET_PTR);

#if (NGX_PCRE)
    ngx_conf_merge_ptr_value(conf->auth_princs_regex, prev->auth_princs_regex,
                             NGX_CONF_UNSET_PTR);
#endif

    ngx_conf_merge_off_value(conf->map_to_local, prev->map_to_local, 0);

    ngx_conf_merge_off_value(conf->delegate_credentials,
                             prev->delegate_credentials, 0);
    ngx_conf_merge_off_value(conf->constrained_delegation,
                             prev->constrained_delegation, 0);

    if (conf->srvcname.len || (conf->constrained_delegation && has_host))
        conf->negotiate_principal = conf->service_principal;

    /* If the configuration asks us to do something unreasonable, produce a
     * warning. */
    if (conf->protect && check_warnings) {
        if (!has_host && short_service_name) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "auth_spnego: auth_gss_service_name \"%V\" and "
                               "first server_name do not supply a "
                               "service/hostname principal. Set "
                               "auth_gss_service_name to a full "
                               "service/hostname principal.", &conf->srvcname);
        } else if (conf->constrained_delegation
                   && conf->negotiate_principal == NULL) {
            ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                               "auth_spnego: auth_gss_constrained_delegation "
                               "on needs auth_gss_service_name set to a full "
                               "service/hostname principal");
        }
    }

    ngx_conf_merge_uint_value(conf->channel_binding,
                              prev->channel_binding,
                              NGX_HTTP_AUTH_SPNEGO_CB_OFF);

    ngx_conf_merge_off_value(conf->use_sessions, prev->use_sessions, 0);
    ngx_conf_merge_str_value(conf->session_key_file, prev->session_key_file, "");
    ngx_conf_merge_sec_value(conf->session_timeout, prev->session_timeout, 3600);

    if (conf->protect && conf->use_sessions) {
#if (SPNEGO_HAVE_SESSIONS)
        if (ngx_http_auth_spnego_session_config(cf, prev, conf) != NGX_OK) {
            return NGX_CONF_ERROR;
        }
#else
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_gss_use_sessions requires MIT Kerberos "
                           "with AES256-SHA384 and a Unix SSL or "
                           "--with-compat build");
        return NGX_CONF_ERROR;
#endif
    }

#ifndef NGX_HTTP_AUTH_SPNEGO_HAVE_CB_FLAG
    if (conf->channel_binding != NGX_HTTP_AUTH_SPNEGO_CB_OFF) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_gss_channel_binding is not supported: "
                           "the GSSAPI library lacks GSS_C_CHANNEL_BOUND_FLAG");
        return NGX_CONF_ERROR;
    }
#endif

#if (NGX_DEBUG)
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: protect = %i",
                       conf->protect);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: realm@0x%p = %s",
                       conf->realm.data, conf->realm.data);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: keytab@0x%p = %s",
                       conf->keytab.data, conf->keytab.data);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0,
                       "auth_spnego: service_ccache@0x%p = %s",
                       conf->service_ccache.data, conf->service_ccache.data);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: srvcname@0x%p = %s",
                       conf->srvcname.data, conf->srvcname.data);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: fqun = %i",
                       conf->fqun);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: allow_basic = %i",
                       conf->allow_basic);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: force_realm = %i",
                       conf->force_realm);

    if (NGX_CONF_UNSET_PTR != conf->auth_princs) {
        size_t ii = 0;
        ngx_str_t *auth_princs = conf->auth_princs->elts;
        for (; ii < conf->auth_princs->nelts; ++ii) {
            ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0,
                               "auth_spnego: auth_princs = %.*s",
                               auth_princs[ii].len, auth_princs[ii].data);
        }
    }

#if (NGX_PCRE)
    if (NGX_CONF_UNSET_PTR != conf->auth_princs_regex) {
        size_t ii = 0;
        ngx_regex_elt_t *auth_princs_regex = conf->auth_princs_regex->elts;
        for (; ii < conf->auth_princs_regex->nelts; ++ii) {
            ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0,
                               "auth_spnego: auth_princs_regex = %.*s",
                               ngx_strlen(auth_princs_regex[ii].name),
                               auth_princs_regex[ii].name);
        }
    }
#endif

    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0, "auth_spnego: map_to_local = %i",
                       conf->map_to_local);

    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0,
                       "auth_spnego: delegate_credentials = %i",
                       conf->delegate_credentials);

    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0,
                       "auth_spnego: constrained_delegation = %i",
                       conf->constrained_delegation);
    ngx_conf_log_error(NGX_LOG_DEBUG, cf, 0,
                       "auth_spnego: channel_binding = %ui",
                       conf->channel_binding);
#endif

    return NGX_CONF_OK;
}


/* nginx has stored values only for variables indexed by the configuration. */
static ngx_http_variable_value_t *
ngx_http_auth_spnego_indexed_variable(ngx_http_request_t *r, ngx_str_t *name) {
    ngx_http_core_main_conf_t *cmcf;
    ngx_http_variable_t *var;

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    var = ngx_hash_find(&cmcf->variables_hash,
                        ngx_hash_key(name->data, name->len),
                        name->data, name->len);
    if (var != NULL && (var->flags & NGX_HTTP_VAR_INDEXED)) {
        return &r->variables[var->index];
    }
    return NULL;
}


/* A public subrequest keeps credentials even if its parent refuses them. */
static ngx_http_auth_spnego_loc_conf_t *
ngx_http_auth_spnego_ccache_conf(ngx_http_request_t *r) {
    ngx_http_auth_spnego_loc_conf_t *alcf;

    alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_spnego_module);
    if (alcf->protect) {
        alcf = ngx_http_get_module_loc_conf(r->main, ngx_http_auth_spnego_module);
    }
    return alcf;
}


/* Subrequests share the main request's variables. Before a destination's
 * access check, its settings and principal list decide whether it may read
 * the saved credentials. A filter can also clear the context, without a
 * redirect: uri_changes distinguishes that case and keeps the direct result. */
static ngx_http_auth_spnego_ctx_t *
ngx_http_auth_spnego_ccache_ctx(ngx_http_request_t *r) {
    ngx_http_auth_spnego_ctx_t *ctx;
    ngx_http_auth_spnego_loc_conf_t *alcf;

    ctx = ngx_http_get_module_ctx(r->main, ngx_http_auth_spnego_module);
    alcf = ngx_http_auth_spnego_ccache_conf(r);
    if (!alcf->protect) {
        return ngx_http_auth_spnego_saved_ccache(r);
    }
    if (ctx != NULL) {
        if (!ctx->redirected || ctx->ret == NGX_OK) {
            return ctx;
        }
        return NULL;
    }

    ctx = ngx_http_auth_spnego_saved_ccache(r);
    if (ctx == NULL) {
        return NULL;
    }
    if (ctx->uri_changes == r->main->uri_changes) {
        if (!ctx->redirected || ctx->ret == NGX_OK) {
            return ctx;
        }
        return NULL;
    }
    if (!ngx_http_auth_spnego_same_authorization(r->main, ctx)
        || !ngx_http_auth_spnego_same_auth(ctx, alcf)
        || !ngx_spnego_authorized_principal(r->main, &ctx->user, alcf)) {
        return NULL;
    }
    return ctx;
}


/* Indexed results stay invalid so reads after a redirect recheck access.
 * The default no_cacheable value preserves auth_request_set assignments. */
static ngx_int_t ngx_http_auth_spnego_get_handler(ngx_http_request_t *r,
                                                  ngx_http_variable_value_t *v,
                                                  uintptr_t data) {
    ngx_str_t name = ngx_string(CCACHE_VARIABLE_NAME);
    ngx_http_variable_value_t *stored;
    ngx_http_auth_spnego_ctx_t *ctx;
    ngx_http_core_main_conf_t *cmcf;

    stored = ngx_http_auth_spnego_indexed_variable(r, &name);
    ctx = ngx_http_get_module_ctx(r->main, ngx_http_auth_spnego_module);
    if (v != stored) {
        *v = ngx_http_variable_null_value;
        if (ctx != NULL && !ctx->redirected) {
            return NGX_OK;
        }
        if (ctx == NULL && (ngx_http_auth_spnego_saved_ccache(r) == NULL)) {
            return NGX_OK;
        }
    }

    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    /* Server rewrite precedes destination selection, so access cannot be
     * checked yet. ngx_http_init_phase_handlers() sets location_rewrite_index
     * even when no location rewrite handlers are registered. */
    if (r->phase_handler < (ngx_int_t) cmcf->phase_engine.location_rewrite_index) {
        ctx = ngx_http_auth_spnego_saved_ccache(r);
    } else {
        ctx = ngx_http_auth_spnego_ccache_ctx(r);
    }
    *v = ngx_http_variable_null_value;
    if (ctx != NULL && ctx->ccache.data != NULL) {
        v->len = ctx->ccache.len;
        v->data = ctx->ccache.data;
    }
    if (v == stored) {
        /* Indexed reads must call the getter again after a redirect. */
        v->valid = 0;
    }
    return NGX_OK;
}


/* Keep the module's variable with its login so a refusal cannot destroy the
 * name needed by a later accepting destination. Invalidate indexed storage
 * so a redirect cannot bypass the getter's checks. */
static ngx_int_t ngx_http_auth_spnego_set_variable(ngx_http_request_t *r,
                                                   ngx_str_t *name,
                                                   ngx_str_t *value) {
    ngx_http_auth_spnego_ctx_t *ctx;
    ngx_http_variable_value_t *v;

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_spnego_module);
    if (ctx != NULL) {
        ctx->ccache = *value;
        v = ngx_http_auth_spnego_indexed_variable(r, name);
        if (v != NULL) {
            *v = ngx_http_variable_null_value;
            v->valid = 0;
        }
    }
    return NGX_OK;
}


static ngx_int_t ngx_http_auth_spnego_add_variable(ngx_conf_t *cf,
                                                   ngx_str_t *name) {
    ngx_http_variable_t *var =
        ngx_http_add_variable(cf, name, NGX_HTTP_VAR_NOCACHEABLE);

    if (var == NULL) {
        return NGX_ERROR;
    }

    var->get_handler = ngx_http_auth_spnego_get_handler;
    var->data = 0;

    return NGX_OK;
}


static ngx_int_t ngx_http_auth_spnego_init(ngx_conf_t *cf) {
    ngx_http_handler_pt *h;
    ngx_http_core_main_conf_t *cmcf;

    ngx_http_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_auth_spnego_header_filter;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_auth_spnego_handler;

    ngx_str_t var_name = ngx_string(CCACHE_VARIABLE_NAME);
    if (ngx_http_auth_spnego_add_variable(cf, &var_name) != NGX_OK) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * This function exists only to identify the cleanup entry holding our
 * saved context. After an internal redirect, ngx_http_auth_spnego_get_ctx()
 * finds that entry by comparing its handler to this function's address.
 * The body is deliberately empty because nginx frees the context memory
 * when it destroys the request pool. Note that nginx does something similar
 * with its ngx_http_realip_get_module_ctx() function in
 * src/http/modules/ngx_http_realip_module.c.
 */
static void
ngx_http_auth_spnego_cleanup(void *data) {
}


/* Only saved logins are recovered here. An attached context may describe a
 * failed attempt, and must not replace a saved login in variable reads. */
static ngx_http_auth_spnego_ctx_t *
ngx_http_auth_spnego_get_ctx(ngx_http_request_t *r) {
    ngx_http_auth_spnego_ctx_t *ctx;
    ngx_pool_cleanup_t *cln;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_auth_spnego_cleanup) {
            ctx = cln->data;
            if (ctx->alcf != NULL) {
                return ctx;
            }
        }
    }

    return NULL;
}


/* Discarded logins cannot authenticate again, but public destinations keep
 * their delegated credentials. Server rewrite precedes location selection. */
static ngx_http_auth_spnego_ctx_t *
ngx_http_auth_spnego_saved_ccache(ngx_http_request_t *r) {
    ngx_http_auth_spnego_ctx_t *ctx;
    ngx_http_auth_spnego_loc_conf_t *alcf;
    ngx_http_core_main_conf_t *cmcf;
    ngx_pool_cleanup_t *cln;

    ctx = ngx_http_get_module_ctx(r->main, ngx_http_auth_spnego_module);
    if (ctx != NULL && ctx->ccache.data != NULL) {
        return ctx;
    }
    ctx = ngx_http_auth_spnego_get_ctx(r);
    if (ctx != NULL) {
        return ctx;
    }
    alcf = ngx_http_auth_spnego_ccache_conf(r);
    cmcf = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    /* After an internal redirect, server rewrite uses the server configuration.
     * Check protect only after destination selection at location rewrite.
     * location_rewrite_index is set even without location rewrite handlers. */
    if (alcf->protect
        && r->phase_handler
           >= (ngx_int_t) cmcf->phase_engine.location_rewrite_index) {
        return NULL;
    }
    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_auth_spnego_cleanup) {
            ctx = cln->data;
            if (ctx->alcf == NULL && ctx->ccache.data != NULL) {
                return ctx;
            }
        }
    }
    return NULL;
}


static ngx_int_t
ngx_http_auth_spnego_header_filter(ngx_http_request_t *r)
{
    ngx_http_auth_spnego_ctx_t *ctx;
    ngx_http_auth_spnego_loc_conf_t *alcf;
    ngx_str_t value;
    ngx_uint_t redirected;

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_spnego_module);
    redirected = (ctx != NULL && ctx->redirected);

    /*
     * When a request is redirected to a location with auth_gss off, the
     * saved login is lost. Look it up here so the Negotiate reply is still
     * sent.
     */
    if (ctx == NULL                /* No context yet?             */
        && r == r->main            /* Is this the main request?   */
        && r->internal             /* Was the request redirected? */
        && !r->filter_finalize) {  /* Did every filter succeed?   */
        alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_spnego_module);
        if (alcf->protect == 0) {
            ctx = ngx_http_auth_spnego_get_ctx(r);
            redirected = (ctx != NULL);
        }
    }

#if (SPNEGO_HAVE_SESSIONS)
    if (ctx != NULL && ctx->ret == NGX_OK && ctx->session_expires
        && !ctx->session_authenticated && r == r->main
        && r->headers_out.status >= 200 && r->headers_out.status < 400
        && r->err_status < 400) {
        alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_spnego_module);
        ngx_http_auth_spnego_issue_session(r, ctx, alcf);
    }
#endif

    if (ctx == NULL || ctx->ret != NGX_OK || ctx->token_out_b64.len == 0) {
        return ngx_http_next_header_filter(r);
    }

    /* After a redirect, 401 and 403 describe the destination's challenge or
     * refusal, so they do not carry the saved login's reply token. */
    if (redirected) {
        if (r->headers_out.status    == NGX_HTTP_UNAUTHORIZED
            || r->headers_out.status == NGX_HTTP_FORBIDDEN) {
            return ngx_http_next_header_filter(r);
        }
    }

    value.len = sizeof("Negotiate ") - 1 + ctx->token_out_b64.len;
    value.data = ngx_pnalloc(r->pool, value.len);
    if (value.data == NULL) {
        return NGX_ERROR;
    }
    ngx_snprintf(value.data, value.len, "Negotiate %V", &ctx->token_out_b64);

    if (ngx_http_auth_spnego_add_www_authenticate(r, &value, 1) != NGX_OK) {
        return NGX_ERROR;
    }

    return ngx_http_next_header_filter(r);
}


static ngx_int_t
ngx_http_auth_spnego_add_www_authenticate(ngx_http_request_t *r,
                                          ngx_str_t *value, ngx_uint_t hash)
{
    ngx_table_elt_t *h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    h->hash = hash;
#if defined(nginx_version) && nginx_version >= 1023000
    h->next = r->headers_out.www_authenticate;
#endif
    h->key.len = sizeof("WWW-Authenticate") - 1;
    h->key.data = (u_char *)"WWW-Authenticate";
    h->value = *value;

    r->headers_out.www_authenticate = h;
    return NGX_OK;
}


static ngx_int_t
ngx_http_auth_spnego_add_basic_header(ngx_http_request_t *r,
                                      ngx_http_auth_spnego_loc_conf_t *alcf,
                                      ngx_uint_t hash)
{
    ngx_str_t value = ngx_null_string;
    value.len = sizeof("Basic realm=\"\", charset=\"UTF-8\"") - 1 + alcf->realm.len;
    value.data = ngx_pcalloc(r->pool, value.len);
    if (value.data == NULL) {
        return NGX_ERROR;
    }
    ngx_snprintf(value.data, value.len, "Basic realm=\"%V\", charset=\"UTF-8\"",
                 &alcf->realm);
    return ngx_http_auth_spnego_add_www_authenticate(r, &value, hash);
}


static ngx_int_t
ngx_http_auth_spnego_headers_basic_only(ngx_http_request_t *r,
                                        ngx_http_auth_spnego_ctx_t *ctx,
                                        ngx_http_auth_spnego_loc_conf_t *alcf) {
    if (ngx_http_auth_spnego_add_basic_header(r, alcf, 1) != NGX_OK) {
        return NGX_ERROR;
    }
    ctx->head = 1;
    return NGX_OK;
}


static ngx_int_t
ngx_http_auth_spnego_headers(ngx_http_request_t *r,
                             ngx_http_auth_spnego_ctx_t *ctx, ngx_str_t *token,
                             ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_str_t value = ngx_null_string;

    if (token == NULL) {
        value.len = sizeof("Negotiate") - 1;
        value.data = (u_char *)"Negotiate";
    } else {
        value.len = sizeof("Negotiate") + token->len; /* \0 used for space */
        value.data = ngx_pcalloc(r->pool, value.len);
        if (value.data == NULL) {
            return NGX_ERROR;
        }
        ngx_snprintf(value.data, value.len, "Negotiate %V", token);
    }

    if (ngx_http_auth_spnego_add_www_authenticate(r, &value, 1) != NGX_OK) {
        return NGX_ERROR;
    }

    if (alcf->allow_basic) {
        if (ngx_http_auth_spnego_add_basic_header(r, alcf, 2) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    ctx->head = 1;
    return NGX_OK;
}


static bool
ngx_spnego_authorized_principal(ngx_http_request_t *r, ngx_str_t *princ,
                                ngx_http_auth_spnego_loc_conf_t *alcf) {
    if (NGX_CONF_UNSET_PTR == alcf->auth_princs
#if (NGX_PCRE)
        && NGX_CONF_UNSET_PTR == alcf->auth_princs_regex
#endif
    ) {
        return true;
    }

    if (NGX_CONF_UNSET_PTR != alcf->auth_princs) {
        spnego_debug1("Testing against %d auth princs",
                      alcf->auth_princs->nelts);

        ngx_str_t *auth_princs = alcf->auth_princs->elts;
        size_t i = 0;
        for (; i < alcf->auth_princs->nelts; ++i) {
            if (auth_princs[i].len != princ->len) {
                continue;
            }
            if (ngx_strncmp(auth_princs[i].data, princ->data, princ->len) ==
                0) {
                spnego_debug2("Authorized user %.*s", princ->len, princ->data);
                return true;
            }
        }
    }
#if (NGX_PCRE)
    if (NGX_CONF_UNSET_PTR != alcf->auth_princs_regex) {
        spnego_debug1("Testing against %d auth princs regex",
                      alcf->auth_princs_regex->nelts);

        if (ngx_regex_exec_array(alcf->auth_princs_regex, princ,
                                 r->connection->log) == NGX_OK) {
            return true;
        }
    }
#endif

    return false;
}


ngx_int_t ngx_http_auth_spnego_token(ngx_http_request_t *r,
                                     ngx_http_auth_spnego_ctx_t *ctx) {
    ngx_str_t token;
    ngx_str_t decoded;
    size_t nego_sz = sizeof("Negotiate");

    if (r->headers_in.authorization == NULL) {
        return NGX_DECLINED;
    }

    /* defensive guard: skip re-decoding */
    if (ctx->token.len)
        return NGX_OK;

    token = r->headers_in.authorization->value;

    if (token.len < nego_sz ||
        ngx_strncasecmp(token.data, (u_char *)"Negotiate ", nego_sz) != 0) {
        return NGX_DECLINED;
    }

    token.len -= nego_sz;
    token.data += nego_sz;

    while (token.len && token.data[0] == ' ') {
        token.len--;
        token.data++;
    }

    if (token.len == 0) {
        return NGX_DECLINED;
    }

    decoded.len = ngx_base64_decoded_length(token.len);
    decoded.data = ngx_pnalloc(r->pool, decoded.len);
    if (decoded.data == NULL) {
        return NGX_ERROR;
    }

    if (ngx_decode_base64(&decoded, &token) != NGX_OK) {
        return NGX_DECLINED;
    }

    ctx->token.len = decoded.len;
    ctx->token.data = decoded.data;
    spnego_debug1("Token (base64), length: %uz", token.len);

    return NGX_OK;
}


static krb5_error_code ngx_http_auth_spnego_store_krb5_creds(
    ngx_http_request_t *r, krb5_context kcontext, krb5_principal principal,
    krb5_ccache ccache, krb5_creds *creds) {
    krb5_error_code kerr = 0;

    /* Heimdal can return success with an empty credential when out of
     * memory. Writing it to the cache would read a NULL principal. */
    if (creds->client == NULL) {
        spnego_log_error("Kerberos error: No initial credentials returned");
        return KRB5KRB_ERR_GENERIC;
    }

    if ((kerr = krb5_cc_initialize(kcontext, ccache, principal))) {
        spnego_log_error("Kerberos error: Cannot initialize ccache");
        spnego_log_krb5_error(kcontext, kerr);
        return kerr;
    }

    if ((kerr = krb5_cc_store_cred(kcontext, ccache, creds))) {
        spnego_log_error("Kerberos error: Cannot store credentials");
        spnego_log_krb5_error(kcontext, kerr);
        return kerr;
    }

    return kerr;
}


static krb5_error_code ngx_http_auth_spnego_store_gss_creds(
    ngx_http_request_t *r, krb5_context kcontext, krb5_principal principal,
    krb5_ccache ccache, gss_cred_id_t creds) {
    OM_uint32 major_status, minor_status;
    krb5_error_code kerr = 0;

    if ((kerr = krb5_cc_initialize(kcontext, ccache, principal))) {
        spnego_log_error("Kerberos error: Cannot initialize ccache");
        spnego_log_krb5_error(kcontext, kerr);
        return kerr;
    }

    major_status = gss_krb5_copy_ccache(&minor_status, creds, ccache);
    if (GSS_ERROR(major_status)) {
        spnego_log_error("%s", get_gss_error(r->pool, major_status, minor_status,
                                             "ngx_http_auth_spnego_store_gss_creds() failed"));
        return KRB5_CC_WRITE;
    }

    return kerr;
}


static void ngx_http_auth_spnego_krb5_destroy_ccache(void *data) {
    krb5_context kcontext = NULL;
    krb5_ccache ccache = NULL;
    krb5_error_code kerr = 0;

    char *ccname = (char *)data;

    if ((kerr = krb5_init_context(&kcontext))) {
        goto done;
    }

    if ((kerr = krb5_cc_resolve(kcontext, ccname, &ccache))) {
        goto done;
    }

    krb5_cc_destroy(kcontext, ccache);
done:
    if (kcontext)
        krb5_free_context(kcontext);
}


static char *
ngx_http_auth_spnego_build_ccache_name(ngx_pool_t *pool, krb5_context kcontext,
                                       krb5_ccache ccache)
{
    const char *cc_type = krb5_cc_get_type(kcontext, ccache);
    const char *cc_name = krb5_cc_get_name(kcontext, ccache);
    size_t size = ngx_strlen(cc_type) + 1 + ngx_strlen(cc_name) + 1;
    char *result = ngx_palloc(pool, size);
    if (result == NULL)
        return NULL;
    ngx_snprintf((u_char *)result, size, "%s:%s%Z", cc_type, cc_name);
    return result;
}


static ngx_int_t
ngx_http_auth_spnego_store_delegated_creds(ngx_http_request_t *r,
                                           const char *principal_name,
                                           creds_info delegated_creds) {
    krb5_context kcontext = NULL;
    krb5_principal principal = NULL;
    krb5_ccache ccache = NULL;
    krb5_error_code kerr = 0;
    char *ccname = NULL;
    bool ccname_owned_by_cleanup = false;

    if (!delegated_creds.data) {
        spnego_log_error(
            "ngx_http_auth_spnego_store_delegated_creds() NULL credentials");
        goto done;
    }

    if ((kerr = krb5_init_context(&kcontext))) {
        spnego_log_error("Kerberos error: Cannot initialize kerberos context");
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    if ((kerr = krb5_parse_name(kcontext, principal_name, &principal))) {
        spnego_log_error("Kerberos error: Cannot parse principal \"%s\"",
                         principal_name);
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    if ((kerr = krb5_cc_new_unique(kcontext, "FILE", NULL, &ccache))) {
        spnego_log_error("Kerberos error: Cannot create unique ccache");
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    switch (delegated_creds.type) {
    case TYPE_GSS_CRED_ID_T:
        kerr = ngx_http_auth_spnego_store_gss_creds(
            r, kcontext, principal, ccache,
            (gss_cred_id_t)delegated_creds.data);
        break;
    case TYPE_KRB5_CREDS:
        kerr = ngx_http_auth_spnego_store_krb5_creds(
            r, kcontext, principal, ccache,
            (krb5_creds *)delegated_creds.data);
        break;
    default:
        kerr = KRB5KRB_ERR_GENERIC;
    }

    if (kerr)
        goto done;

    ccname = ngx_http_auth_spnego_build_ccache_name(r->pool, kcontext, ccache);
    if (ccname == NULL) {
        kerr = ENOMEM;
        goto done;
    }

    ngx_str_t var_name = ngx_string(CCACHE_VARIABLE_NAME);

    ngx_str_t var_value = ngx_null_string;
    var_value.data = (u_char *)ccname;
    var_value.len = ngx_strlen(ccname);

    ngx_pool_cleanup_t *cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        kerr = ENOMEM;
        goto done;
    }

    cln->handler = ngx_http_auth_spnego_krb5_destroy_ccache;
    cln->data = ccname;
    ccname_owned_by_cleanup = true;

    ngx_http_auth_spnego_set_variable(r, &var_name, &var_value);
done:
    if (principal)
        krb5_free_principal(kcontext, principal);
    if (ccache) {
        if (ccname_owned_by_cleanup)
            krb5_cc_close(kcontext, ccache);
        else
            krb5_cc_destroy(kcontext, ccache);
    }
    if (kcontext)
        krb5_free_context(kcontext);

    return kerr ? NGX_ERROR : NGX_OK;
}

/*
 * Return a pointer to the start of the realm part (i.e. after the
 * first unescaped '@').
 */
static u_char *
ngx_http_auth_spnego_realm_from_str(ngx_str_t s, size_t *realm_len)
{
    u_char *p, *at = NULL;
    u_char prev = 0;

    for (p = s.data; p < s.data + s.len; p++) {
        if (prev == '\\' && *p == '\\') {
            prev = 0;
            continue;
        } else if (*p == '@' && prev != '\\') {
            at = p;
            break;
        }
        prev = *p;
    }

    if (at == NULL)
        return NULL;

    if (realm_len)
        *realm_len = (size_t)(s.data + s.len - (at + 1));

    return at + 1;
}

#if (NGX_HAVE_HEIMDAL_GSSAPI)
/* Heimdal gives a principal's realm and components as C strings. */
static bool ngx_http_auth_spnego_same_service(krb5_context kcontext,
                                              krb5_principal service,
                                              krb5_principal princ) {
    const char *name = krb5_principal_get_comp_string(kcontext, service, 0);
    const char *comp = krb5_principal_get_comp_string(kcontext, princ, 0);

    if (name == NULL || comp == NULL)
        return false;

    return ngx_strcmp(name, comp) == 0;
}

static bool ngx_http_auth_spnego_same_realm(krb5_context kcontext,
                                            ngx_str_t *realm,
                                            krb5_principal princ) {
    const char *name = krb5_principal_get_realm(kcontext, princ);

    if (name == NULL || ngx_strlen(name) != realm->len)
        return false;

    return ngx_strncmp(name, realm->data, realm->len) == 0;
}
#else
/* MIT gives them as counted data. */
static bool ngx_http_auth_spnego_same_service(krb5_context kcontext,
                                              krb5_principal service,
                                              krb5_principal princ) {
    krb5_data *name = krb5_princ_component(kcontext, service, 0);
    krb5_data *comp = krb5_princ_component(kcontext, princ, 0);

    if (name == NULL || comp == NULL || name->length != comp->length)
        return false;

    return ngx_memcmp(name->data, comp->data, name->length) == 0;
}

static bool ngx_http_auth_spnego_same_realm(krb5_context kcontext,
                                            ngx_str_t *realm,
                                            krb5_principal princ) {
    krb5_data *name = krb5_princ_realm(kcontext, princ);

    if (name->length != realm->len)
        return false;

    return ngx_memcmp(name->data, realm->data, realm->len) == 0;
}
#endif

/* Adds a keytab principal to the list of principals to check. */
static krb5_error_code ngx_http_auth_spnego_add_principal(
    krb5_context kcontext, ngx_pool_t *pool, ngx_array_t **princs,
    krb5_principal princ) {
    krb5_principal copy, *elts;
    ngx_uint_t i;
    krb5_error_code code;

    if (!*princs) {
        *princs = ngx_array_create(pool, 4, sizeof(krb5_principal));
        if (!*princs)
            return ENOMEM;
    }

    /* A principal with several keys in the keytab is tried at most once. */
    elts = (*princs)->elts;
    for (i = 0; i < (*princs)->nelts; i++) {
        if (krb5_principal_compare(kcontext, elts[i], princ))
            return 0;
    }

    code = krb5_copy_principal(kcontext, princ, &copy);
    if (code)
        return code;

    elts = ngx_array_push(*princs);
    if (!elts) {
        krb5_free_principal(kcontext, copy);
        return ENOMEM;
    }
    *elts = copy;
    return 0;
}

/* Frees the list of principals to check. */
static void ngx_http_auth_spnego_free_principals(krb5_context kcontext,
                                                 ngx_array_t *princs) {
    krb5_principal *elts;
    ngx_uint_t i;

    if (!princs)
        return;

    elts = princs->elts;
    for (i = 0; i < princs->nelts; i++)
        krb5_free_principal(kcontext, elts[i]);
    princs->nelts = 0;
}

/*
 * Tells whether a keytab principal belongs to the configured service.
 * service is NULL when auth_gss_service_name is empty.
 */
static bool ngx_http_auth_spnego_is_service(
    krb5_context kcontext, ngx_http_auth_spnego_loc_conf_t *alcf,
    krb5_principal server, krb5_principal service, krb5_principal princ) {
    if (ngx_strchr(alcf->srvcname.data, '/'))
        return krb5_principal_compare_any_realm(kcontext, server, princ);

    if (!service)
        return true;

    return ngx_http_auth_spnego_same_service(kcontext, service, princ);
}

/*
 * Collects the keytab principals of the configured service.  The keytab is
 * read completely before any service ticket is requested, so a file keytab is
 * not kept locked while the KDC answers.
 */
static krb5_error_code ngx_http_auth_spnego_service_principals(
    krb5_context kcontext, ngx_pool_t *pool, krb5_keytab keytab,
    ngx_http_auth_spnego_loc_conf_t *alcf, krb5_principal server,
    ngx_array_t **princs) {
    krb5_kt_cursor cursor;
    krb5_keytab_entry entry;
    krb5_principal service = NULL;
    krb5_error_code code = 0;
    krb5_error_code next;

    if (alcf->srvcname.len && !ngx_strchr(alcf->srvcname.data, '/')) {
        code = krb5_parse_name_flags(kcontext,
                                     (const char *)alcf->srvcname.data,
                                     KRB5_PRINCIPAL_PARSE_NO_REALM, &service);
        if (code)
            return code;
    }

    code = krb5_kt_start_seq_get(kcontext, keytab, &cursor);
    if (code) {
        if (service)
            krb5_free_principal(kcontext, service);
        return code;
    }

    /* Heimdal frees the entry it is given when it cannot read the next one. */
    ngx_memzero(&entry, sizeof(entry));

    while ((next = krb5_kt_next_entry(kcontext, keytab, &entry,
                                      &cursor)) == 0) {
        if (ngx_http_auth_spnego_is_service(kcontext, alcf, server, service,
                                            entry.principal))
            code = ngx_http_auth_spnego_add_principal(kcontext, pool, princs,
                                                      entry.principal);
        krb5_kt_free_entry(kcontext, &entry);
        if (code)
            break;
    }

    krb5_kt_end_seq_get(kcontext, keytab, &cursor);
    if (service)
        krb5_free_principal(kcontext, service);

    /* A failed add also stops the loop before KRB5_KT_END. */
    if (code == 0 && next != KRB5_KT_END)
        code = next;
    return code;
}

/*
 * GSS-API can only use the user's ticket through a credential cache.  Reusing
 * the ticket krb5_get_init_creds_password() already obtained, instead of
 * gss_acquire_cred_with_password(), avoids sending the password to the KDC a
 * second time for every Basic login.
 */
static krb5_error_code ngx_http_auth_spnego_user_cred(
    ngx_http_request_t *r, krb5_context kcontext, krb5_creds *creds,
    krb5_ccache *ccache, gss_cred_id_t *user) {
    OM_uint32 major_status, minor_status;
    krb5_error_code code;

    code = krb5_cc_new_unique(kcontext, "MEMORY", NULL, ccache);
    if (!code)
        code = ngx_http_auth_spnego_store_krb5_creds(r, kcontext,
                                                     creds->client, *ccache,
                                                     creds);
    if (code)
        return code;

    major_status = gss_krb5_import_cred(&minor_status, *ccache, NULL, NULL,
                                        user);
    if (GSS_ERROR(major_status)) {
        spnego_log_error("%s", get_gss_error(r->pool, major_status, minor_status,
                                             "gss_krb5_import_cred() failed"));
        return KRB5KRB_ERR_GENERIC;
    }
    return 0;
}

/*
 * Checks the user's credentials by requesting a ticket for princ and
 * accepting it with the keytab.  GSS-API is used instead of
 * krb5_verify_init_creds() because it accepts an older key version in the
 * keytab when given a NULL principal.
 */
static krb5_error_code ngx_http_auth_spnego_check_ticket(
    ngx_http_request_t *r, krb5_context kcontext,
    ngx_http_auth_spnego_loc_conf_t *alcf, gss_cred_id_t user,
    krb5_keytab keytab, krb5_principal princ) {
    OM_uint32 major_status, minor_status, minor_status2;
    gss_buffer_desc service;
    gss_buffer_desc token = GSS_C_EMPTY_BUFFER;
    gss_buffer_desc reply = GSS_C_EMPTY_BUFFER;
    gss_name_t target = GSS_C_NO_NAME;
    gss_cred_id_t acceptor = GSS_C_NO_CREDENTIAL;
    gss_ctx_id_t init_context = GSS_C_NO_CONTEXT;
    gss_ctx_id_t accept_context = GSS_C_NO_CONTEXT;
    gss_OID_desc krb5_mech = *gss_mech_krb5;
    krb5_principal keytab_principal;
    char *unparsed;

    /*
     * A NULL principal lets gss_krb5_import_cred() use every key in the
     * keytab, as Negotiate does without auth_gss_service_name.
     */
    keytab_principal = NULL;
    if (alcf->srvcname.len)
        keytab_principal = princ;

    if (krb5_unparse_name(kcontext, princ, &unparsed))
        return KRB5KRB_ERR_GENERIC;

    /* Heimdal's GSS-API imports a principal only from its text form. */
    service.value = unparsed;
    service.length = ngx_strlen(unparsed);
    major_status = gss_import_name(&minor_status, &service,
                                   (gss_OID)GSS_KRB5_NT_PRINCIPAL_NAME,
                                   &target);
    spnego_free_unparsed_name(kcontext, unparsed);

    if (!GSS_ERROR(major_status))
        major_status = gss_krb5_import_cred(&minor_status, NULL,
                                            keytab_principal, keytab,
                                            &acceptor);
    /* Without GSS_C_MUTUAL_FLAG the exchange is a single token. */
    if (!GSS_ERROR(major_status))
        major_status = gss_init_sec_context(
            &minor_status, user, &init_context, target, &krb5_mech, 0,
            GSS_C_INDEFINITE, GSS_C_NO_CHANNEL_BINDINGS, GSS_C_NO_BUFFER,
            NULL, &token, NULL, NULL);
    if (!GSS_ERROR(major_status))
        major_status = gss_accept_sec_context(
            &minor_status, &accept_context, acceptor, &token,
            GSS_C_NO_CHANNEL_BINDINGS, NULL, NULL, &reply, NULL, NULL, NULL);
    if (major_status != GSS_S_COMPLETE)
        spnego_debug1("%s", get_gss_error(r->pool, major_status, minor_status,
                                          "Basic credentials not accepted"));

    gss_release_buffer(&minor_status2, &token);
    gss_release_buffer(&minor_status2, &reply);
    gss_delete_sec_context(&minor_status2, &init_context, GSS_C_NO_BUFFER);
    gss_delete_sec_context(&minor_status2, &accept_context, GSS_C_NO_BUFFER);
    gss_release_cred(&minor_status2, &acceptor);
    gss_release_name(&minor_status2, &target);
    if (major_status != GSS_S_COMPLETE)
        return KRB5KRB_ERR_GENERIC;
    return 0;
}

/*
 * Tells whether princ is in auth_gss_realm, the realm of user names without
 * a realm.  The check tries keys in that realm first.  With an empty
 * auth_gss_service_name this is true for every principal, because Negotiate
 * then accepts any key in the keytab.
 */
static bool ngx_http_auth_spnego_in_realm(krb5_context kcontext,
                                          ngx_http_auth_spnego_loc_conf_t *alcf,
                                          krb5_principal princ) {
    if (alcf->srvcname.len == 0)
        return true;

    return ngx_http_auth_spnego_same_realm(kcontext, &alcf->realm, princ);
}

/*
 * Checks the user's ticket against the service principals until one accepts
 * it.  Principals in the realm of user names are tried first.
 */
static krb5_error_code ngx_http_auth_spnego_check_principals(
    ngx_http_request_t *r, krb5_context kcontext,
    ngx_http_auth_spnego_loc_conf_t *alcf, gss_cred_id_t user,
    krb5_keytab keytab, ngx_array_t *princs) {
    krb5_principal *princ = princs->elts;
    ngx_uint_t i;
    krb5_error_code code = KRB5_KT_NOTFOUND;

    for (i = 0; i < princs->nelts; i++) {
        if (!ngx_http_auth_spnego_in_realm(kcontext, alcf, princ[i]))
            continue;
        code = ngx_http_auth_spnego_check_ticket(r, kcontext, alcf, user,
                                                 keytab, princ[i]);
        if (code == 0)
            return 0;
    }

    for (i = 0; i < princs->nelts; i++) {
        if (ngx_http_auth_spnego_in_realm(kcontext, alcf, princ[i]))
            continue;
        code = ngx_http_auth_spnego_check_ticket(r, kcontext, alcf, user,
                                                 keytab, princ[i]);
        if (code == 0)
            return 0;
    }
    return code;
}

/*
 * Verifies that the real KDC checked the user's password.  A service ticket
 * for the user must be accepted with a key of the configured service from the
 * keytab, or with any key when auth_gss_service_name is empty.  Returns
 * KRB5_KT_NOTFOUND when the keytab holds no key of the service.
 */
static krb5_error_code ngx_http_auth_spnego_verify_basic_creds(
    ngx_http_request_t *r, krb5_context kcontext,
    ngx_http_auth_spnego_loc_conf_t *alcf, krb5_principal server,
    krb5_keytab keytab, krb5_creds *creds) {
    krb5_ccache ccache = NULL;
    gss_cred_id_t user = GSS_C_NO_CREDENTIAL;
    OM_uint32 minor_status;
    ngx_array_t *princs = NULL;
    krb5_error_code code;

    code = ngx_http_auth_spnego_service_principals(kcontext, r->pool, keytab,
                                                   alcf, server, &princs);
    /* On success, princs is NULL exactly when no keytab principal matched. */
    if (code == 0 && !princs)
        code = KRB5_KT_NOTFOUND;
    if (code == 0)
        code = ngx_http_auth_spnego_user_cred(r, kcontext, creds, &ccache,
                                              &user);
    if (code == 0)
        code = ngx_http_auth_spnego_check_principals(r, kcontext, alcf, user,
                                                     keytab, princs);
    ngx_http_auth_spnego_free_principals(kcontext, princs);

    gss_release_cred(&minor_status, &user);
    if (ccache)
        krb5_cc_destroy(kcontext, ccache);
    return code;
}

ngx_int_t ngx_http_auth_spnego_basic(ngx_http_request_t *r,
                                     ngx_http_auth_spnego_ctx_t *ctx,
                                     ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_str_t user;
    user.data = NULL;
    ngx_str_t new_user;
    ngx_int_t ret = NGX_DECLINED;

    krb5_context kcontext = NULL;
    krb5_error_code code;
    krb5_principal client = NULL;
    krb5_principal server = NULL;
    krb5_creds creds;
    krb5_keytab keytab = NULL;
    krb5_get_init_creds_opt *options = NULL;
    char *name = NULL;
    u_char *realm = NULL;
    size_t realm_len = 0;

    code = krb5_init_context(&kcontext);
    if (code) {
        spnego_log_error("Kerberos error: Cannot initialize kerberos context");
        return NGX_ERROR;
    }

    /* The keytab search below also works without a service principal. */
    if (alcf->service_principal != NULL) {
        code = krb5_parse_name(kcontext, alcf->service_principal, &server);

        if (code) {
            spnego_log_error("Kerberos error:  Unable to parse service name");
            spnego_log_krb5_error(kcontext, code);
            spnego_error(NGX_ERROR);
        }

        code = krb5_unparse_name(kcontext, server, &name);
        if (code) {
            spnego_log_error("Kerberos error: Cannot unparse servicename");
            spnego_log_krb5_error(kcontext, code);
            spnego_error(NGX_ERROR);
        }

        spnego_free_unparsed_name(kcontext, name);
        name = NULL;
    }

    /* krb5_parse_name() below reads the name as a C string, while the
     * auth_gss_authorized_principal(_regex) checks and $remote_user use
     * its full length. A NUL byte would make them see different names. */
    if (ngx_strlchr(r->headers_in.user.data,
                    r->headers_in.user.data + r->headers_in.user.len, '\0')
        != NULL) {
        spnego_log_error("Basic auth username contains a NUL byte");
        spnego_error(NGX_DECLINED);
    }

    /* The password is also passed to Kerberos as a C string, so a NUL byte
     * would silently truncate it. */
    if (ngx_strlchr(r->headers_in.passwd.data,
                    r->headers_in.passwd.data + r->headers_in.passwd.len, '\0')
        != NULL) {
        spnego_log_error("Basic auth password contains a NUL byte");
        spnego_error(NGX_DECLINED);
    }

    realm = ngx_http_auth_spnego_realm_from_str(r->headers_in.user, &realm_len);
    user.len = r->headers_in.user.len + 1;
    if (realm == NULL) {
        if (alcf->force_realm && alcf->realm.len && alcf->realm.data) {
            user.len += alcf->realm.len + 1; /* +1 for @ */
            user.data = ngx_palloc(r->pool, user.len);
            if (user.data == NULL) {
                spnego_log_error("Not enough memory");
                spnego_error(NGX_ERROR);
            }
            ngx_snprintf(user.data, user.len, "%V@%V%Z", &r->headers_in.user,
                         &alcf->realm);
        } else {
            user.data = ngx_palloc(r->pool, user.len);
            if (user.data == NULL) {
                spnego_log_error("Not enough memory");
                spnego_error(NGX_ERROR);
            }
            ngx_snprintf(user.data, user.len, "%V%Z", &r->headers_in.user);
        }
    } else {
        if (alcf->realm.len && alcf->realm.data &&
            realm_len == alcf->realm.len &&
            ngx_strncmp(realm, alcf->realm.data, alcf->realm.len) == 0) {
            user.data = ngx_palloc(r->pool, user.len);
            if (user.data == NULL) {
                spnego_log_error("Not enough memory");
                spnego_error(NGX_ERROR);
            }
            ngx_snprintf(user.data, user.len, "%V%Z", &r->headers_in.user);
            ngx_http_auth_spnego_strip_realm(r, alcf);
        } else if (alcf->force_realm) {
            ngx_str_t short_user;

            short_user.data = r->headers_in.user.data;
            short_user.len = (realm - 1) - r->headers_in.user.data;
            user.len = short_user.len + 1;
            if (alcf->realm.len && alcf->realm.data)
                user.len += alcf->realm.len + 1;
            user.data = ngx_pcalloc(r->pool, user.len);
            if (user.data == NULL) {
                spnego_log_error("Not enough memory");
                spnego_error(NGX_ERROR);
            }
            if (alcf->realm.len && alcf->realm.data)
                ngx_snprintf(user.data, user.len, "%V@%V%Z", &short_user,
                             &alcf->realm);
            else
                ngx_snprintf(user.data, user.len, "%V%Z", &short_user);
            /*
             * Rewrite $remote_user with the forced realm.
             * If the forced realm is shorter than the
             * specified realm, we can reuse the original
             * buffer.
             */
            if (r->headers_in.user.len >= user.len - 1)
                r->headers_in.user.len = user.len - 1;
            else {
                new_user.len = user.len - 1;
                new_user.data = ngx_palloc(r->pool, new_user.len);
                if (new_user.data == NULL) {
                    spnego_log_error("Not enough memory");
                    spnego_error(NGX_ERROR);
                }
                r->headers_in.user.data = new_user.data;
                r->headers_in.user.len = new_user.len;
            }
            ngx_memcpy(r->headers_in.user.data, user.data,
                       r->headers_in.user.len);
        } else {
            user.data = ngx_palloc(r->pool, user.len);
            if (user.data == NULL) {
                spnego_log_error("Not enough memory");
                spnego_error(NGX_ERROR);
            }
            ngx_snprintf(user.data, user.len, "%V%Z", &r->headers_in.user);
        }
    }

    spnego_debug1("Attempting authentication with principal %s",
                  (const char *)user.data);

    code = krb5_parse_name(kcontext, (const char *)user.data, &client);
    if (code) {
        spnego_log_error("Kerberos error: Unable to parse username");
        spnego_debug1("username is %s.", (const char *)user.data);
        spnego_log_krb5_error(kcontext, code);
        spnego_error(NGX_ERROR);
    }

    memset(&creds, 0, sizeof(creds));

    code = krb5_unparse_name(kcontext, client, &name);
    if (code) {
        spnego_log_error("Kerberos error: Cannot unparse username");
        spnego_log_krb5_error(kcontext, code);
        spnego_error(NGX_ERROR);
    }

    code = krb5_get_init_creds_opt_alloc(kcontext, &options);
    if (code) {
        spnego_log_error("Kerberos error: Cannot allocate options structure");
        spnego_log_krb5_error(kcontext, code);
        spnego_error(NGX_ERROR);
    }

    char *passwd = ngx_pnalloc(r->pool, r->headers_in.passwd.len + 1);
    if (passwd == NULL) {
        spnego_log_error("Not enough memory");
        spnego_error(NGX_ERROR);
    }
    ngx_memcpy(passwd, r->headers_in.passwd.data, r->headers_in.passwd.len);
    passwd[r->headers_in.passwd.len] = '\0';

    /* keytab_prefix_path would double a FILE: prefix the admin wrote. */
    code = krb5_kt_resolve(kcontext, alcf->keytab_path, &keytab);
    if (code) {
        spnego_log_error("Kerberos error: Cannot resolve keytab %s",
                         alcf->keytab_path);
        spnego_log_krb5_error(kcontext, code);
        spnego_error(NGX_ERROR);
    }

    code = krb5_get_init_creds_password(kcontext, &creds, client,
                                        passwd, NULL,
                                        NULL, 0, NULL, options);
    if (code) {
        spnego_log_error("Kerberos error: Credentials failed");
        spnego_log_krb5_error(kcontext, code);
        if (code == KRB5KDC_ERR_PREAUTH_FAILED
            || code == KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN) {
            spnego_error(NGX_DECLINED);
        }
        spnego_error(NGX_ERROR);
    }

    /* With canonicalize in krb5.conf, the KDC can answer for another
     * principal than the one requested. */
    if (!krb5_principal_compare(kcontext, client, creds.client)) {
        spnego_log_error("Kerberos error: Credentials are for another "
                         "principal");
        krb5_free_cred_contents(kcontext, &creds);
        spnego_error(NGX_DECLINED);
    }

    code = ngx_http_auth_spnego_verify_basic_creds(r, kcontext, alcf, server,
                                                   keytab, &creds);
    if (code == KRB5_KT_NOTFOUND) {
        spnego_log_error("Kerberos error: No key of the service in keytab %s "
                         "to verify credentials", alcf->keytab_path);
        krb5_free_cred_contents(kcontext, &creds);
        spnego_error(NGX_DECLINED);
    }
    if (code) {
        spnego_log_error("Kerberos error: Cannot verify credentials");
        spnego_log_krb5_error(kcontext, code);
        krb5_free_cred_contents(kcontext, &creds);
        spnego_error(NGX_DECLINED);
    }

    if (alcf->delegate_credentials) {
        creds_info delegated_creds = {&creds, TYPE_KRB5_CREDS};
        ngx_http_auth_spnego_store_delegated_creds(r, name, delegated_creds);
    }

    krb5_free_cred_contents(kcontext, &creds);
    /* Append Kerberos realm to $remote_user if not already present. */
    if (alcf->fqun &&
        !ngx_http_auth_spnego_realm_from_str(r->headers_in.user, NULL)) {
        const char *realm_at = strrchr(name, '@');
        const char *krb5realm = (realm_at && realm_at[1]) ? realm_at + 1 : NULL;
        if (krb5realm) {
            new_user.len = r->headers_in.user.len + 1 + ngx_strlen(krb5realm);
            new_user.data = ngx_palloc(r->pool, new_user.len);
            if (new_user.data == NULL) {
                spnego_log_error("Not enough memory");
                spnego_error(NGX_ERROR);
            }
            ngx_snprintf(new_user.data, new_user.len, "%V@%s",
                         &r->headers_in.user, krb5realm);
            r->headers_in.user.data = new_user.data;
            r->headers_in.user.len = new_user.len;
        }
    }

    spnego_debug1("Setting $remote_user to %V", &r->headers_in.user);
    if (ngx_http_auth_spnego_set_bogus_authorization(r) != NGX_OK)
        spnego_log_error("Failed to set $remote_user");

    spnego_debug0("ngx_http_auth_spnego_basic: returning NGX_OK");

    ret = NGX_OK;

end:
    if (name)
        spnego_free_unparsed_name(kcontext, name);
    if (client)
        krb5_free_principal(kcontext, client);
    if (server)
        krb5_free_principal(kcontext, server);
    if (keytab)
        krb5_kt_close(kcontext, keytab);
    if (options)
        krb5_get_init_creds_opt_free(kcontext, options);

    krb5_free_context(kcontext);

    return ret;
}

/*
 * Conditionally strip the configured realm suffix from $remote_user.
 */
static void
ngx_http_auth_spnego_strip_realm(ngx_http_request_t *r,
                                  ngx_http_auth_spnego_loc_conf_t *alcf)
{
    u_char *realm;
    size_t rlen;

    if (alcf->fqun || !alcf->realm.len || !alcf->realm.data)
        return;

    realm = ngx_http_auth_spnego_realm_from_str(r->headers_in.user, &rlen);
    if (realm == NULL || rlen != alcf->realm.len)
        return;

    if (ngx_strncmp(realm, alcf->realm.data, alcf->realm.len) == 0)
        r->headers_in.user.len -= alcf->realm.len + 1;
}

/*
 * Because 'remote_user' is assumed to be provided by basic authorization
 * (see ngx_http_variable_remote_user) we are forced to create a bogus
 * non-Negotiate authorization header.  This is called only after the
 * Negotiate token has been fully consumed, so it does not interfere with
 * SPNEGO processing.
 */
ngx_int_t ngx_http_auth_spnego_set_bogus_authorization(ngx_http_request_t *r) {
    const char *bogus_passwd = "bogus_auth_gss_passwd";
    ngx_str_t plain, encoded, final;

    if (r->headers_in.user.len == 0) {
        spnego_debug0("ngx_http_auth_spnego_set_bogus_authorization: no user "
                      "NGX_DECLINED");
        return NGX_DECLINED;
    }

    /* +1 because of the ":" in "user:password" */
    plain.len = r->headers_in.user.len + ngx_strlen(bogus_passwd) + 1;
    plain.data = ngx_pnalloc(r->pool, plain.len);
    if (plain.data == NULL) {
        return NGX_ERROR;
    }

    ngx_snprintf(plain.data, plain.len, "%V:%s", &r->headers_in.user,
                 bogus_passwd);

    encoded.len = ngx_base64_encoded_length(plain.len);
    encoded.data = ngx_pnalloc(r->pool, encoded.len);
    if (encoded.data == NULL) {
        return NGX_ERROR;
    }

    ngx_encode_base64(&encoded, &plain);

    final.len = sizeof("Basic ") + encoded.len - 1;
    final.data = ngx_pnalloc(r->pool, final.len);
    if (final.data == NULL) {
        return NGX_ERROR;
    }

    ngx_snprintf(final.data, final.len, "Basic %V", &encoded);

    /* WARNING clobbering authorization header value */
    r->headers_in.authorization->value.len = final.len;
    r->headers_in.authorization->value.data = final.data;

    spnego_debug0(
        "ngx_http_auth_spnego_set_bogus_authorization: bogus user set");
    return NGX_OK;
}


static char *
ngx_http_auth_spnego_build_tgs_principal(ngx_pool_t *pool,
                                         const char *princ_name) {
    const char *realm = strrchr(princ_name, '@');
    if (!realm || !realm[1])
        return NULL;
    realm++;
    size_t realm_len = ngx_strlen(realm);
    size_t name_len = sizeof(KRB5_TGS_NAME) + 2 * realm_len + 2; /* krbtgt/REALM@REALM\0 */

    char *name = ngx_pcalloc(pool, name_len);
    if (!name)
        return NULL;

    ngx_snprintf((u_char *)name, name_len, "%s/%s@%s%Z",
                 KRB5_TGS_NAME, realm, realm);
    return name;
}


static krb5_error_code ngx_http_auth_spnego_verify_server_credentials(
    ngx_http_request_t *r, krb5_context kcontext, const char *principal_name,
    krb5_ccache ccache) {
    krb5_creds match_creds;
    krb5_creds creds;
    krb5_timestamp now;
    krb5_error_code kerr = 0;
    krb5_principal principal = NULL;
    char *tgs_principal_name = NULL;
    char *princ_name = NULL;

    memset(&match_creds, 0, sizeof(match_creds));
    memset(&creds, 0, sizeof(creds));

    if ((kerr = krb5_cc_get_principal(kcontext, ccache, &principal))) {
        spnego_log_error("Kerberos error: Cannot get principal from ccache");
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    if ((kerr = krb5_unparse_name(kcontext, principal, &princ_name))) {
        spnego_log_error("Kerberos error: Cannot unparse principal");
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    if (ngx_strcmp(principal_name, princ_name) != 0) {
        spnego_log_error("Kerberos error: Principal name mismatch");
        kerr = KRB5KRB_ERR_GENERIC;
        goto done;
    }

    tgs_principal_name =
        ngx_http_auth_spnego_build_tgs_principal(r->pool, princ_name);
    if (!tgs_principal_name) {
        spnego_log_error("ngx_http_auth_spnego_build_tgs_principal() failed");
        kerr = ENOMEM;
        goto done;
    }

    if ((kerr = krb5_parse_name(kcontext, tgs_principal_name,
                                &match_creds.server))) {
        spnego_log_error("Kerberos error: Cannot parse principal: %s",
                         tgs_principal_name);
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    match_creds.client = principal;

    if ((kerr = krb5_cc_retrieve_cred(kcontext, ccache, 0, &match_creds,
                                      &creds))) {
        spnego_log_error("Kerberos error: Cannot retrieve credentials");
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    if ((kerr = krb5_timeofday(kcontext, &now))) {
        spnego_log_error("Kerberos error: Could not get current time");
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    if ((now + RENEWAL_TIME) > creds.times.endtime) {
        spnego_debug2("Credentials for %s have expired or will expire soon at "
                      "%d - renewing",
                      princ_name, creds.times.endtime);
        kerr = KRB5KRB_AP_ERR_TKT_EXPIRED;
    } else {
        spnego_debug2("Credentials for %s will expire at %d", princ_name,
                      creds.times.endtime);
    }
done:
    if (princ_name)
        spnego_free_unparsed_name(kcontext, princ_name);
    if (principal)
        krb5_free_principal(kcontext, principal);
    if (match_creds.server)
        krb5_free_principal(kcontext, match_creds.server);
    if (creds.client)
        krb5_free_cred_contents(kcontext, &creds);

    return kerr;
}


static ngx_int_t ngx_http_auth_spnego_obtain_server_credentials(
    ngx_http_request_t *r, ngx_shm_zone_t *shm_zone, const char *service_name,
    const char *keytab_prefix_path, const char *service_ccache_prefix_path) {
    krb5_context kcontext = NULL;
    krb5_keytab keytab = NULL;
    krb5_ccache ccache = NULL;
    krb5_error_code kerr = 0;
    krb5_principal principal = NULL;
    krb5_get_init_creds_opt *options = NULL;
    krb5_creds creds;
    char *principal_name = NULL;
    char *tgs_principal_name = NULL;
    const char *cc_name = NULL;
    OM_uint32 gss_minor;

    memset(&creds, 0, sizeof(creds));

    if ((kerr = krb5_init_context(&kcontext))) {
        spnego_log_error("Kerberos error: Cannot initialize kerberos context");
        spnego_log_krb5_error(kcontext, kerr);
        goto done;
    }

    if (service_ccache_prefix_path != NULL) {
        cc_name = service_ccache_prefix_path;
        if ((kerr = krb5_cc_resolve(kcontext, cc_name, &ccache))) {
            spnego_log_error("Kerberos error: Cannot resolve ccache %s",
                             cc_name);
            spnego_log_krb5_error(kcontext, kerr);
            goto done;
        }
    } else {
        if ((kerr = krb5_cc_default(kcontext, &ccache))) {
            spnego_log_error("Kerberos error: Cannot get default ccache");
            spnego_log_krb5_error(kcontext, kerr);
            goto done;
        }
        cc_name = ngx_http_auth_spnego_build_ccache_name(r->pool, kcontext,
                                                         ccache);
        if (cc_name == NULL) {
            spnego_log_error("Not enough memory for default ccache name");
            kerr = ENOMEM;
            goto done;
        }
    }

    if ((kerr = ngx_http_auth_spnego_verify_server_credentials(
             r, kcontext, service_name, ccache))) {
        if (kerr == KRB5_FCC_NOFILE || kerr == KRB5KRB_AP_ERR_TKT_EXPIRED) {
            if ((kerr = krb5_parse_name(kcontext, service_name, &principal))) {
                spnego_log_error("Kerberos error: Cannot parse principal %s",
                                 service_name);
                spnego_log_krb5_error(kcontext, kerr);
                goto done;
            }
            if ((kerr =
                     krb5_unparse_name(kcontext, principal, &principal_name))) {
                spnego_log_error("Kerberos error: Cannot unparse principal");
                spnego_log_krb5_error(kcontext, kerr);
                goto done;
            }
        } else {
            spnego_log_error(
                "Kerberos error: Error verifying server credentials");
            spnego_log_krb5_error(kcontext, kerr);
            goto done;
        }
    } else {
        spnego_debug0("Server credentials valid");
        goto done;
    }

    ngx_slab_pool_t *shpool = (ngx_slab_pool_t *)shm_zone->shm.addr;

    ngx_shmtx_lock(&shpool->mutex);

    kerr = ngx_http_auth_spnego_verify_server_credentials(r, kcontext,
                                                          service_name, ccache);
    if ((kerr != KRB5_FCC_NOFILE && kerr != KRB5KRB_AP_ERR_TKT_EXPIRED))
        goto unlock;

    if ((kerr = krb5_kt_resolve(kcontext, keytab_prefix_path, &keytab))) {
        spnego_log_error("Kerberos error: Cannot resolve keytab %s",
                         keytab_prefix_path);
        spnego_log_krb5_error(kcontext, kerr);
        goto unlock;
    }

    spnego_debug1("Obtaining new credentials for %s", principal_name);

    if ((kerr = krb5_get_init_creds_opt_alloc(kcontext, &options))) {
        spnego_log_error("Kerberos error: Cannot allocate options structure");
        spnego_log_krb5_error(kcontext, kerr);
        goto unlock;
    }

    krb5_get_init_creds_opt_set_forwardable(options, 1);

    tgs_principal_name =
        ngx_http_auth_spnego_build_tgs_principal(r->pool, principal_name);
    if (!tgs_principal_name) {
        spnego_log_error("ngx_http_auth_spnego_build_tgs_principal() failed");
        kerr = ENOMEM;
        goto unlock;
    }

    if ((kerr = krb5_get_init_creds_keytab(kcontext, &creds, principal, keytab,
                                           0, tgs_principal_name, options))) {
        spnego_log_error(
            "Kerberos error: Cannot obtain credentials for principal %s",
            principal_name);
        spnego_log_krb5_error(kcontext, kerr);
        goto unlock;
    }

    if ((kerr = ngx_http_auth_spnego_store_krb5_creds(r, kcontext, principal,
                                                      ccache, &creds))) {
        spnego_debug0("ngx_http_auth_spnego_store_krb5_creds() failed");
        goto unlock;
    }

unlock:
    ngx_shmtx_unlock(&shpool->mutex);
done:
    if (!kerr) {
        spnego_debug0("Successfully obtained server credentials");
        /* failure is logged but not fatal: gss_acquire_cred will fail on its own */
        if (GSS_ERROR(gss_krb5_ccache_name(&gss_minor, cc_name, NULL)))
            spnego_log_error("gss_krb5_ccache_name() failed for %s", cc_name);
    } else {
        spnego_debug0("Failed to obtain server credentials");
    }

    if (principal_name)
        spnego_free_unparsed_name(kcontext, principal_name);
    if (principal)
        krb5_free_principal(kcontext, principal);
    if (creds.client)
        krb5_free_cred_contents(kcontext, &creds);
    if (options)
        krb5_get_init_creds_opt_free(kcontext, options);
    if (keytab)
        krb5_kt_close(kcontext, keytab);
    if (ccache)
        krb5_cc_close(kcontext, ccache);
    if (kcontext)
        krb5_free_context(kcontext);

    return kerr ? NGX_ERROR : NGX_OK;
}

#if (NGX_HTTP_SSL)
/*
 * Build a gss_channel_bindings_t for the selected channel binding type.
 *
 * Returns GSS_C_NO_CHANNEL_BINDINGS on error; to be treated as a hard failure.
 */
static gss_channel_bindings_t
ngx_http_auth_spnego_build_channel_binding(ngx_http_request_t *r,
                                            ngx_uint_t type)
{
    SSL                    *ssl = r->connection->ssl->connection;
    gss_channel_bindings_t  cb;
    unsigned char          *app_data;
    size_t                  app_data_len;

    if (type == NGX_HTTP_AUTH_SPNEGO_CB_EXPORTER) {
        static const char  prefix[] = "tls-exporter:";
        unsigned char      exported[32];

        if (SSL_export_keying_material(ssl, exported, sizeof(exported),
                                       "EXPORTER-Channel-Binding",
                                       sizeof("EXPORTER-Channel-Binding") - 1,
                                       NULL, 0, 1) != 1) {
            spnego_log_error("SSL_export_keying_material() failed");
            return GSS_C_NO_CHANNEL_BINDINGS;
        }

        app_data_len = (sizeof(prefix) - 1) + sizeof(exported);
        app_data     = ngx_palloc(r->pool, app_data_len);
        if (app_data == NULL)
            return GSS_C_NO_CHANNEL_BINDINGS;

        u_char *p = ngx_cpymem(app_data, prefix, sizeof(prefix) - 1);
        ngx_memcpy(p, exported, sizeof(exported));

    } else if (type == NGX_HTTP_AUTH_SPNEGO_CB_SERVER_EP) {
        static const char  prefix[]    = "tls-server-end-point:";
        X509              *cert;
        const EVP_MD      *md;
        EVP_MD_CTX        *mdctx;
        unsigned char     *der, *der_p;
        unsigned char      hash[EVP_MAX_MD_SIZE];
        unsigned int       hash_len;
        int                der_len, sig_hash_nid;

        cert = SSL_get_certificate(ssl);
        if (cert == NULL)
            return GSS_C_NO_CHANNEL_BINDINGS;

        /* RFC 5929 §4: use cert's sig-hash unless it's MD5/SHA-1 */
        md = EVP_sha256();
        if (OBJ_find_sigid_algs(X509_get_signature_nid(cert),
                                &sig_hash_nid, NULL)
            && sig_hash_nid != NID_md5 && sig_hash_nid != NID_sha1)
        {
            const EVP_MD *candidate = EVP_get_digestbynid(sig_hash_nid);
            if (candidate != NULL)
                md = candidate;
        }

        der_len = i2d_X509(cert, NULL);
        if (der_len <= 0)
            return GSS_C_NO_CHANNEL_BINDINGS;

        der = der_p = ngx_palloc(r->pool, der_len);
        if (der == NULL)
            return GSS_C_NO_CHANNEL_BINDINGS;
        /* Make sure the encoding actually succeeds, or we're in big trouble */
        if (i2d_X509(cert, &der_p) != der_len)
            return GSS_C_NO_CHANNEL_BINDINGS;

        mdctx = EVP_MD_CTX_new();
        if (mdctx == NULL)
            return GSS_C_NO_CHANNEL_BINDINGS;
        if (EVP_DigestInit_ex(mdctx, md, NULL) != 1 ||
            EVP_DigestUpdate(mdctx, der, der_len) != 1 ||
            EVP_DigestFinal_ex(mdctx, hash, &hash_len) != 1) {
            spnego_log_error("EVP digest failed computing "
                             "tls-server-end-point channel binding");
            EVP_MD_CTX_free(mdctx);
            return GSS_C_NO_CHANNEL_BINDINGS;
        }
        EVP_MD_CTX_free(mdctx);

        app_data_len = (sizeof(prefix) - 1) + hash_len;
        app_data     = ngx_palloc(r->pool, app_data_len);
        if (app_data == NULL)
            return GSS_C_NO_CHANNEL_BINDINGS;

        u_char *p = ngx_cpymem(app_data, prefix, sizeof(prefix) - 1);
        ngx_memcpy(p, hash, hash_len);

    } else {
        return GSS_C_NO_CHANNEL_BINDINGS;
    }

    cb = ngx_pcalloc(r->pool, sizeof(struct gss_channel_bindings_struct));
    if (cb == NULL)
        return GSS_C_NO_CHANNEL_BINDINGS;

    cb->application_data.length = app_data_len;
    cb->application_data.value  = app_data;

    return cb;
}
#endif /* NGX_HTTP_SSL */

ngx_int_t
ngx_http_auth_spnego_auth_user_gss(ngx_http_request_t *r,
                                   ngx_http_auth_spnego_ctx_t *ctx,
                                   ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_int_t ret = NGX_DECLINED;
    ngx_str_t spnego_token = ngx_null_string;
    OM_uint32 major_status, minor_status, ret_flags, lifetime = 0;
    gss_OID actual_mech = GSS_C_NO_OID;
    gss_buffer_desc service = GSS_C_EMPTY_BUFFER;
    gss_name_t my_gss_name = GSS_C_NO_NAME;

    gss_cred_id_t my_gss_creds = GSS_C_NO_CREDENTIAL;
    gss_cred_id_t delegated_creds = GSS_C_NO_CREDENTIAL;

    gss_buffer_desc input_token = GSS_C_EMPTY_BUFFER;
    gss_ctx_id_t gss_context = GSS_C_NO_CONTEXT;
    gss_name_t client_name = GSS_C_NO_NAME;
    gss_buffer_desc output_token = GSS_C_EMPTY_BUFFER;
    gss_channel_bindings_t cb;
#if (SPNEGO_HAVE_SESSIONS)
    bool gss_complete = false;
#endif

    if (ctx == NULL || ctx->token.len == 0)
        return ret;

    spnego_debug0("GSSAPI authorizing");

    major_status = gsskrb5_register_acceptor_identity(alcf->keytab_path);
    if (GSS_ERROR(major_status)) {
        spnego_log_error("gsskrb5_register_acceptor_identity() failed for %s",
                         alcf->keytab_path);
        spnego_error(NGX_ERROR);
    }
    spnego_debug1("Use keytab %s", alcf->keytab_path);

    if (alcf->negotiate_principal) {
        service.length = ngx_strlen(alcf->service_principal);
        service.value = alcf->service_principal;

        spnego_debug1("Using service principal: %s", alcf->service_principal);
        major_status =
            gss_import_name(&minor_status, &service,
                            (gss_OID)GSS_KRB5_NT_PRINCIPAL_NAME, &my_gss_name);
        if (GSS_ERROR(major_status)) {
            spnego_log_error("%s Used service principal: %s",
                             get_gss_error(r->pool, major_status, minor_status,
                                           "gss_import_name() failed"),
                             alcf->service_principal);
            spnego_error(NGX_ERROR);
        }
        gss_buffer_desc human_readable_gss_name = GSS_C_EMPTY_BUFFER;
        major_status = gss_display_name(&minor_status, my_gss_name,
                                        &human_readable_gss_name, NULL);

        if (GSS_ERROR(major_status)) {
            spnego_log_error("%s Used service principal: %s",
                             get_gss_error(r->pool, major_status, minor_status,
                                           "gss_display_name() failed"),
                             alcf->service_principal);
        } else {  /* gss_display_name() was successful */
            spnego_debug2("my_gss_name %*s", human_readable_gss_name.length,
                          human_readable_gss_name.value);
        }
        if (human_readable_gss_name.length) {
            gss_release_buffer(&minor_status, &human_readable_gss_name);
        }

        if (alcf->constrained_delegation) {
            ngx_http_auth_spnego_obtain_server_credentials(
                r, alcf->shm_zone, alcf->service_principal,
                alcf->keytab_prefix_path, alcf->service_ccache_prefix_path);
        }

        /* Obtain credentials */
        major_status = gss_acquire_cred(
            &minor_status, my_gss_name, GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
            (alcf->constrained_delegation ? GSS_C_BOTH : GSS_C_ACCEPT),
            &my_gss_creds, NULL, NULL);

        if (GSS_ERROR(major_status)) {
            spnego_log_error("%s Used service principal: %s",
                             get_gss_error(r->pool, major_status, minor_status,
                                           "gss_acquire_cred() failed"),
                             (u_char *)service.value);
            spnego_error(NGX_ERROR);
        }
    }

    input_token.length = ctx->token.len;
    input_token.value = (void *)ctx->token.data;

    cb = GSS_C_NO_CHANNEL_BINDINGS;
    if (alcf->channel_binding != NGX_HTTP_AUTH_SPNEGO_CB_OFF) {
#if (NGX_HTTP_SSL)
        if (r->connection->ssl == NULL) {
            spnego_log_error("auth_gss_channel_binding configured but "
                             "connection is not via TLS");
            spnego_error(NGX_ERROR);
        }
        cb = ngx_http_auth_spnego_build_channel_binding(r, alcf->channel_binding);
        if (cb == GSS_C_NO_CHANNEL_BINDINGS) {
            spnego_log_error("failed to build channel binding");
            spnego_error(NGX_ERROR);
        }
#endif
    }

    major_status = gss_accept_sec_context(
        &minor_status, &gss_context, my_gss_creds, &input_token,
        cb, &client_name, &actual_mech, &output_token,
        &ret_flags, &lifetime, &delegated_creds);

    if (GSS_ERROR(major_status)) {
        spnego_debug1("%s", get_gss_error(r->pool, major_status, minor_status,
                                          "gss_accept_sec_context() failed"));
        spnego_error(NGX_DECLINED);
    }

#if (SPNEGO_HAVE_SESSIONS)
    gss_complete = (major_status == GSS_S_COMPLETE);
#endif

    if (major_status & GSS_S_CONTINUE_NEEDED) {
        spnego_debug0("only one authentication iteration allowed");
        spnego_error(NGX_DECLINED);
    }

#ifdef NGX_HTTP_AUTH_SPNEGO_HAVE_CB_FLAG
    if (alcf->channel_binding != NGX_HTTP_AUTH_SPNEGO_CB_OFF
        && !(ret_flags & GSS_C_CHANNEL_BOUND_FLAG)) {
        spnego_log_error("channel binding required but not provided by client");
        spnego_error(NGX_DECLINED);
    }
#endif

    if (output_token.length) {
        spnego_token.data = (u_char *)output_token.value;
        spnego_token.len = output_token.length;

        ctx->token_out_b64.len = ngx_base64_encoded_length(spnego_token.len);
        ctx->token_out_b64.data =
            ngx_pcalloc(r->pool, ctx->token_out_b64.len + 1);
        if (ctx->token_out_b64.data == NULL) {
            spnego_log_error("Not enough memory");
            gss_release_buffer(&minor_status, &output_token);
            spnego_error(NGX_ERROR);
        }
        ngx_encode_base64(&ctx->token_out_b64, &spnego_token);
        gss_release_buffer(&minor_status, &output_token);
    } else {
        ctx->token_out_b64.len = 0;
    }

    /* get the authenticated client principal name */
    major_status =
        gss_display_name(&minor_status, client_name, &output_token, NULL);
    if (GSS_ERROR(major_status)) {
        spnego_log_error("%s", get_gss_error(r->pool, major_status, minor_status,
                                             "gss_display_name() failed"));
        spnego_error(NGX_ERROR);
    }

    if (output_token.length && alcf->map_to_local) {
        /* Apply local rules to map Kerberos Principals to short names */
        gss_OID_desc krb5_mech = *gss_mech_krb5;
        gss_release_buffer(&minor_status, &output_token);
        output_token = (gss_buffer_desc)GSS_C_EMPTY_BUFFER;
        major_status = gss_localname(&minor_status, client_name, &krb5_mech,
                                     &output_token);
        if (GSS_ERROR(major_status)) {
            spnego_log_error("%s", get_gss_error(r->pool, major_status, minor_status,
                                                 "gss_localname() failed"));
            spnego_error(NGX_DECLINED);
        }
    }

    if (output_token.length) {
        char *username = ngx_pnalloc(r->pool, output_token.length + 1);
        if (username == NULL) {
            spnego_log_error("Not enough memory");
            spnego_error(NGX_ERROR);
        }
        ngx_memcpy(username, output_token.value, output_token.length);
        username[output_token.length] = '\0';

        if (alcf->delegate_credentials) {
            creds_info creds = {delegated_creds, TYPE_GSS_CRED_ID_T};
            ngx_http_auth_spnego_store_delegated_creds(r, username, creds);
        }

        r->headers_in.user.data = (u_char *)username;
        r->headers_in.user.len = output_token.length;
        ngx_http_auth_spnego_strip_realm(r, alcf);

        /* needed for ngx_http_variable_remote_user */
        if (ngx_http_auth_spnego_set_bogus_authorization(r) != NGX_OK) {
            spnego_log_error("Failed to set remote_user");
        }
        spnego_debug1("user is %V", &r->headers_in.user);
#if (SPNEGO_HAVE_SESSIONS)
        /* Only completed Kerberos authentication may establish a session.
         * Never extend the session past the remaining GSS context lifetime. */
        if (alcf->use_sessions && r->connection->ssl != NULL
            && gss_complete && actual_mech != GSS_C_NO_OID
            && actual_mech->length == gss_mech_krb5->length
            && ngx_memcmp(actual_mech->elements, gss_mech_krb5->elements,
                          actual_mech->length) == 0 && lifetime != 0) {
            uint64_t ttl = (uint64_t)alcf->session_timeout;
            if (lifetime != GSS_C_INDEFINITE && lifetime < ttl) {
                ttl = lifetime;
            }
            ctx->session_issued = (uint64_t)ngx_time();
            ctx->session_expires = ctx->session_issued + ttl;
        }
#endif
    }

    gss_release_buffer(&minor_status, &output_token);
    output_token = (gss_buffer_desc)GSS_C_EMPTY_BUFFER;

    ret = NGX_OK;
    goto end;

end:

    if (output_token.length)
        gss_release_buffer(&minor_status, &output_token);

    if (client_name != GSS_C_NO_NAME)
        gss_release_name(&minor_status, &client_name);

    if (gss_context != GSS_C_NO_CONTEXT)
        gss_delete_sec_context(&minor_status, &gss_context, GSS_C_NO_BUFFER);

    if (my_gss_name != GSS_C_NO_NAME)
        gss_release_name(&minor_status, &my_gss_name);

    if (my_gss_creds != GSS_C_NO_CREDENTIAL)
        gss_release_cred(&minor_status, &my_gss_creds);

    if (delegated_creds != GSS_C_NO_CREDENTIAL)
        gss_release_cred(&minor_status, &delegated_creds);

    return ret;
}


static bool
ngx_http_auth_spnego_same_string(ngx_str_t *a, ngx_str_t *b) {
    if (a->len != b->len) {
        return false;
    }
    if (a->len == 0) {
        return true;
    }
    if (ngx_strncmp(a->data, b->data, a->len) != 0) {
        return false;
    }
    return true;
}


/*
 * Given the location of the saved login a and the destination b, reusing
 * the login requires the same values for every setting the login path reads:
 * 1. The same username handling (realm formatting and local name mapping).
 * 2. The same authentication requirements (realm, keytab, service principal,
 *    and channel binding).
 * 3. The same credential delegation settings, including the service
 *    credential cache path when constrained delegation is enabled.
 * 4. Basic allowed at b when the saved login was a Basic login.
 * 5. The same auth_gss_force_realm when the saved login was a Basic login.
 *
 * Different settings get b's normal challenge instead of a check of the
 * bogus basic auth header.
 */
static bool
ngx_http_auth_spnego_same_auth(ngx_http_auth_spnego_ctx_t *ctx,
                               ngx_http_auth_spnego_loc_conf_t *b) {
    ngx_http_auth_spnego_loc_conf_t *a = ctx->alcf;

    if (a->fqun                      != b->fqun
        || a->map_to_local           != b->map_to_local
        || !ngx_http_auth_spnego_same_string(&a->realm, &b->realm)
        || !ngx_http_auth_spnego_same_string(&a->keytab, &b->keytab)
        || a->channel_binding        != b->channel_binding
        || a->delegate_credentials   != b->delegate_credentials
        || a->constrained_delegation != b->constrained_delegation) {
        return false;
    }

#if (SPNEGO_HAVE_SESSIONS)
    /* Cookie-derived credentials may never cross into a location requiring
     * fresh GSS/Basic auth or a different session trust scope. */
    if (ctx->session_authenticated) {
        return b->use_sessions && b->session_key != NULL
               && ngx_http_auth_spnego_same_string(&a->session_scope,
                                                    &b->session_scope)
               && ngx_memcmp(a->session_key, b->session_key,
                             SPNEGO_SESSION_KEY_SIZE) == 0
               && ctx->session_issued <= (uint64_t)ngx_time()
               && ctx->session_expires > (uint64_t)ngx_time()
               && ctx->session_expires - ctx->session_issued
                  <= (uint64_t)b->session_timeout;
    }
#endif

    /* An empty token marks a Basic login, which needs Basic allowed at b. */
    if (ctx->token.len == 0 && !b->allow_basic) {
        return false;
    }

    /* A Basic login's user name depends on auth_gss_force_realm. */
    if (ctx->token.len == 0 && a->force_realm != b->force_realm) {
        return false;
    }

    if (a->constrained_delegation) {
        if (!ngx_http_auth_spnego_same_string(&a->service_ccache,
                                              &b->service_ccache)) {
            return false;
        }
    }

    const char *a_sp = a->service_principal;
    const char *b_sp = b->service_principal;

    /* Compare the effective principal so an unpinned Negotiate login is
     * never reused in a pinned location. */
    if (ctx->token.len != 0) {
        a_sp = a->negotiate_principal;
        b_sp = b->negotiate_principal;
    }

    if (a_sp == b_sp) {
        return true;
    }
    if (a_sp == NULL || b_sp == NULL) {
        return false;
    }
    if (ngx_strcmp(a_sp, b_sp) != 0) {
        return false;
    }
    return true;
}


/*
 * Whether the authorization header still holds the value it had right after
 * the saved login. Another module may have changed or removed it since.
 * Compare the content with a copy, not the data pointer: a module can
 * change the bytes in place or set the length to 0 while the pointer stays
 * the same, and the saved login would then be reused for credentials it
 * never checked.
 */
static bool
ngx_http_auth_spnego_same_authorization(ngx_http_request_t *r,
                                        ngx_http_auth_spnego_ctx_t *ctx) {
    ngx_table_elt_t *h = r->headers_in.authorization;

#if (SPNEGO_HAVE_SESSIONS)
    if (ctx->session_authenticated) {
        ngx_str_t cookie = ngx_null_string;
        /* A changed or removed cookie, or newly supplied Authorization
         * header, invalidates the saved cookie login on a redirect. */
        return h == NULL
               && ngx_http_auth_spnego_find_session(r, &cookie) == NGX_OK
               && ngx_http_auth_spnego_same_string(&cookie,
                                                   &ctx->session_cookie);
    }
#endif
    if (h == NULL || (h->value.len != ctx->authorization_set.len)) {
        return false;
    }
    if (ngx_memcmp(h->value.data, ctx->authorization_set.data,
                   h->value.len) != 0) {
        return false;
    }
    return true;
}


/* Remove the saved login's challenge. ngx_http_auth_spnego_restore_login
 * decides whether to keep it for a retained 401. nginx can reuse a header
 * list entry after clearing headers, so both the name and saved value must
 * match before suppressing it. */
static void
ngx_http_auth_spnego_clear_challenge(ngx_http_request_t *r,
                                     ngx_http_auth_spnego_ctx_t *ctx) {
    ngx_table_elt_t *h = ctx->challenge;

    if (h == NULL) {
        return;
    }
    if (h->key.len       == sizeof("WWW-Authenticate") - 1
        && ngx_strncasecmp(h->key.data, (u_char *)"WWW-Authenticate",
                           sizeof("WWW-Authenticate") - 1) == 0
        && h->value.data == ctx->challenge_value.data
        && h->value.len  == ctx->challenge_value.len) {
        h->hash = 0;
        if (r->headers_out.www_authenticate == h) {
#if defined(nginx_version) && nginx_version >= 1023000
            r->headers_out.www_authenticate = h->next;
#else
            r->headers_out.www_authenticate = NULL;
#endif
        }
    }
    ctx->challenge = NULL;
}


/* On satisfy all, finalize directly to bypass core auth_delay (not a
 * credential failure). On satisfy any, return NGX_HTTP_UNAUTHORIZED so
 * other access modules such as allow and auth_basic still decide. */
static ngx_int_t
ngx_http_auth_spnego_unauthorized_by_satisfy(ngx_http_request_t *r,
                                             ngx_http_auth_spnego_ctx_t *ctx) {
    ngx_http_core_loc_conf_t *clcf =
        ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    if (clcf->satisfy == NGX_HTTP_SATISFY_ANY) {
        return (ctx->ret = NGX_HTTP_UNAUTHORIZED);
    }

    ctx->ret = NGX_DONE;
    ngx_http_finalize_request(r, NGX_HTTP_UNAUTHORIZED);
    return NGX_DONE;
}


#if (SPNEGO_HAVE_SESSIONS)
static void
ngx_http_auth_spnego_session_remote_user(ngx_http_request_t *r, bool valid) {
    ngx_str_t name = ngx_string("remote_user");
    ngx_http_variable_value_t *v =
        ngx_http_auth_spnego_indexed_variable(r, &name);

    if (v != NULL) {
        *v = ngx_http_variable_null_value;
        if (valid) {
            v->data = r->headers_in.user.data;
            v->len = r->headers_in.user.len;
        } else {
            v->valid = 0;
        }
    }
}
#endif

/* Changed settings cannot authenticate the saved login's bogus header.
 * Keep the login for a later accepting location, but suppress its username
 * and reply token here. Negotiate challenges bypass nginx's auth_delay,
 * as in the ordinary authentication path. */
static ngx_int_t
ngx_http_auth_spnego_challenge_again(ngx_http_request_t *r,
                                     ngx_http_auth_spnego_ctx_t *ctx,
                                     ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_int_t ret;

    ngx_http_auth_spnego_clear_challenge(r, ctx);
    ngx_str_set(&r->headers_in.user, "");
#if (SPNEGO_HAVE_SESSIONS)
    if (ctx->session_authenticated) {
        ngx_http_auth_spnego_session_remote_user(r, false);
    }
#endif
    if (alcf->allow_basic) {
        ret = ngx_http_auth_spnego_headers_basic_only(r, ctx, alcf);
    } else {
        ret = ngx_http_auth_spnego_headers(r, ctx, NULL, alcf);
    }
    if (ret == NGX_ERROR) {
        return (ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR);
    }
    ctx->challenge = r->headers_out.www_authenticate;
    ctx->challenge_value = ctx->challenge->value;
    if (alcf->allow_basic) {
        return (ctx->ret = NGX_HTTP_UNAUTHORIZED);
    }
    return ngx_http_auth_spnego_unauthorized_by_satisfy(r, ctx);
}


/* A saved login survives a refusal so an error_page destination can accept
 * it. Its result must still describe this location, to withhold credentials
 * and the reply token when this location refuses access. */
static ngx_int_t
ngx_http_auth_spnego_reuse_login(ngx_http_request_t *r,
                                 ngx_http_auth_spnego_ctx_t *ctx,
                                 ngx_http_auth_spnego_loc_conf_t *alcf) {
    if (!ngx_http_auth_spnego_same_auth(ctx, alcf)) {
        spnego_debug0("Authenticated under a different configuration");
        return ngx_http_auth_spnego_challenge_again(r, ctx, alcf);
    }

    r->headers_in.user = ctx->user;
    if (!ngx_spnego_authorized_principal(r, &r->headers_in.user, alcf)) {
        spnego_debug0("User not authorized");
#if (SPNEGO_HAVE_SESSIONS)
        if (ctx->session_authenticated) {
            ngx_str_set(&r->headers_in.user, "");
            ngx_http_auth_spnego_session_remote_user(r, false);
        }
#endif
        return (ctx->ret = NGX_HTTP_FORBIDDEN);
    }
#if (SPNEGO_HAVE_SESSIONS)
    if (ctx->session_authenticated) {
        ngx_http_auth_spnego_session_remote_user(r, true);
    }
#endif
    ctx->head = 0;
    ctx->uri_changes = r->uri_changes;
    spnego_debug0("Already authenticated");
    return (ctx->ret = NGX_OK);
}


/* Record a login in the request pool because nginx clears module contexts
 * on an internal redirect. Copy the header bytes so changes made in place
 * are detected too. Publish the marker only after both allocations succeed. */
static ngx_int_t
ngx_http_auth_spnego_save_login(ngx_http_request_t *r,
                                ngx_http_auth_spnego_ctx_t *ctx,
                                ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_pool_cleanup_t *cln;
    ngx_str_t authorization_set = ngx_null_string;

    if (!ctx->session_authenticated) {
        if (r->headers_in.authorization == NULL) {
            return NGX_ERROR;
        }
        authorization_set = r->headers_in.authorization->value;
        authorization_set.data = ngx_pstrdup(r->pool, &authorization_set);
        if (authorization_set.data == NULL) {
            return NGX_ERROR;
        }
    }

    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        return NGX_ERROR;
    }
    ctx->user = r->headers_in.user;
    ctx->authorization_set = authorization_set;
    ctx->alcf = alcf;
    ctx->uri_changes = r->uri_changes;
    cln->data = ctx;
    cln->handler = ngx_http_auth_spnego_cleanup;
    return NGX_OK;
}


/* Save before authorization so an error_page after a 403 can reuse the
 * login. The caller keeps the refusal as this location's result. */
static ngx_int_t
ngx_http_auth_spnego_save_and_authorize(ngx_http_request_t *r,
                                        ngx_http_auth_spnego_ctx_t *ctx,
                                        ngx_http_auth_spnego_loc_conf_t *alcf) {
    if (ngx_http_auth_spnego_save_login(r, ctx, alcf) != NGX_OK) {
        return (ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR);
    }
    if (!ngx_spnego_authorized_principal(r, &r->headers_in.user,
                                         alcf)) {
        spnego_debug0("User not authorized");
        return (ctx->ret = NGX_HTTP_FORBIDDEN);
    }
    return NGX_OK;
}


#if (SPNEGO_HAVE_SESSIONS)
/*
 * Stateless, non-sliding sessions. MIT Kerberos RFC 8009 encryption
 * supplies a random confounder and a 192-bit integrity tag. The dedicated
 * random key is never used for Kerberos tickets or any other purpose.
 * The plaintext has an explicit version and length-delimited fields:
 * magic | issued (8) | expires (8) | scope length (2) | host length (2)
 * | username length (2) | local TLS port (2) | scope | host
 * | final mapped username.
 */
#define SPNEGO_SESSION_HEADER_SIZE (sizeof(SPNEGO_SESSION_MAGIC) - 1 + 24)

static u_char *
ngx_http_auth_spnego_session_put_uint(u_char *p, uint64_t n, size_t bytes) {
    size_t i;
    for (i = bytes; i != 0; i--) {
        *p++ = (u_char)(n >> ((i - 1) * 8));
    }
    return p;
}

static uint64_t
ngx_http_auth_spnego_session_get_uint(const u_char **p, size_t bytes) {
    uint64_t n = 0;
    while (bytes--) {
        n = (n << 8) | *(*p)++;
    }
    return n;
}

/* Cookies are host-scoped by browsers, not port-scoped. Add the actual
 * local TLS listener port to the authenticated payload so separate
 * services on the same host cannot share a session accidentally. */
static in_port_t
ngx_http_auth_spnego_session_port(ngx_http_request_t *r) {
    if (ngx_connection_local_sockaddr(r->connection, NULL, 0) != NGX_OK) {
        return 0;
    }
    return ngx_inet_get_port(r->connection->local_sockaddr);
}

static bool
ngx_http_auth_spnego_session_valid_user(ngx_str_t *user) {
    size_t i;
    if (user->len == 0 || user->len > SPNEGO_SESSION_MAX_USER) {
        return false;
    }
    /* Keep the same username constraints as the existing Basic-shaped
     * Negotiate path. Do not place control bytes in an identity header. */
    for (i = 0; i < user->len; i++) {
        if (user->data[i] < 0x20 || user->data[i] == 0x7f
            || user->data[i] == ':') {
            return false;
        }
    }
    return true;
}

static void
ngx_http_auth_spnego_session_keyblock(krb5_keyblock *key,
                                     ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_memzero(key, sizeof(*key));
    key->enctype = SPNEGO_SESSION_ENCTYPE;
    key->length = SPNEGO_SESSION_KEY_SIZE;
    key->contents = alcf->session_key;
}

/* Scan every Cookie header and reject ambiguous duplicate names. Do not
 * rely on nginx's first-match parser or accept a partial/truncated value. */
static ngx_int_t
ngx_http_auth_spnego_find_session(ngx_http_request_t *r, ngx_str_t *cookie) {
    ngx_list_part_t *part;
    ngx_table_elt_t *h;
    ngx_uint_t i;
    u_char *p, *end, *start, *stop, *eq, *name_end, *val;
    size_t name_len = sizeof(SPNEGO_SESSION_COOKIE) - 1;
    unsigned found = 0;

    for (part = &r->headers_in.headers.part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (h[i].hash == 0 || h[i].key.len != sizeof("Cookie") - 1
                || ngx_strncasecmp(h[i].key.data, (u_char *)"Cookie",
                                   sizeof("Cookie") - 1) != 0) {
                continue;
            }
            p = h[i].value.data;
            end = p + h[i].value.len;
            while (p < end) {
                start = p;
                while (p < end && *p != ';') {
                    p++;
                }
                stop = p;
                if (p < end) {
                    p++;
                }
                while (start < stop && (*start == ' ' || *start == '\t')) {
                    start++;
                }
                eq = start;
                while (eq < stop && *eq != '=') {
                    eq++;
                }
                name_end = eq;
                while (name_end > start
                       && (name_end[-1] == ' ' || name_end[-1] == '\t')) {
                    name_end--;
                }
                if ((size_t)(name_end - start) != name_len
                    || ngx_memcmp(start, SPNEGO_SESSION_COOKIE, name_len) != 0) {
                    continue;
                }
                if (++found != 1 || eq == stop) {
                    return NGX_DECLINED;
                }
                val = eq + 1;
                while (val < stop && (*val == ' ' || *val == '\t')) {
                    val++;
                }
                while (stop > val && (stop[-1] == ' ' || stop[-1] == '\t')) {
                    stop--;
                }
                cookie->data = val;
                cookie->len = (size_t)(stop - val);
            }
        }
    }
    return found == 1 && cookie->len != 0 ? NGX_OK : NGX_DECLINED;
}

static ngx_int_t
ngx_http_auth_spnego_decode_session(ngx_http_request_t *r, ngx_str_t *cookie,
                                    ngx_str_t *wire) {
    size_t i;
    u_char c;
    ngx_str_t canonical;

    if (cookie->len > ngx_base64_encoded_length(SPNEGO_SESSION_MAX_WIRE)) {
        return NGX_DECLINED;
    }
    for (i = 0; i < cookie->len; i++) {
        c = cookie->data[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return NGX_DECLINED;
        }
    }
    wire->data = ngx_pnalloc(r->pool, ngx_base64_decoded_length(cookie->len));
    canonical.data = ngx_pnalloc(r->pool, cookie->len + 4);
    if (wire->data == NULL || canonical.data == NULL) {
        return NGX_ERROR;
    }
    if (ngx_decode_base64url(wire, cookie) != NGX_OK
        || wire->len == 0 || wire->len > SPNEGO_SESSION_MAX_WIRE) {
        return NGX_DECLINED;
    }
    ngx_encode_base64url(&canonical, wire);
    if (canonical.len != cookie->len
        || ngx_memcmp(canonical.data, cookie->data, cookie->len) != 0) {
        return NGX_DECLINED;
    }
    return NGX_OK;
}

/* Crypto is deliberately independent of a GSS acceptor credential or KDC
 * round trip. Invalid cookies are cache misses, never authenticated users. */
static ngx_int_t
ngx_http_auth_spnego_open_session(ngx_http_request_t *r,
                                  ngx_http_auth_spnego_ctx_t *ctx,
                                  ngx_http_auth_spnego_loc_conf_t *alcf,
                                  ngx_str_t *user) {
    ngx_str_t cookie = ngx_null_string, wire;
    ngx_str_t *host = &r->headers_in.server;
    krb5_context kctx;
    krb5_keyblock key;
    krb5_enc_data encrypted;
    krb5_data plain;
    ngx_int_t rc;
    krb5_error_code err;
    const u_char *p;
    size_t scope_len, host_len, user_len;
    in_port_t port = ngx_http_auth_spnego_session_port(r);
    uint64_t issued, expires, now = (uint64_t)ngx_time();

    if (!port || !host->len || host->len > SPNEGO_SESSION_MAX_HOST
        || alcf->session_key == NULL
        || ngx_http_auth_spnego_find_session(r, &cookie) != NGX_OK) {
        return NGX_DECLINED;
    }
    rc = ngx_http_auth_spnego_decode_session(r, &cookie, &wire);
    if (rc != NGX_OK) {
        return rc;
    }
    ngx_memzero(&plain, sizeof(plain));
    plain.length = wire.len;
    plain.data = ngx_pnalloc(r->pool, wire.len);
    if (plain.data == NULL) {
        return NGX_ERROR;
    }
    kctx = ngx_http_auth_spnego_session_context();
    if (kctx == NULL) {
        return NGX_DECLINED;
    }
    ngx_http_auth_spnego_session_keyblock(&key, alcf);
    ngx_memzero(&encrypted, sizeof(encrypted));
    encrypted.enctype = SPNEGO_SESSION_ENCTYPE;
    encrypted.ciphertext.data = (char *)wire.data;
    encrypted.ciphertext.length = wire.len;
    err = krb5_c_decrypt(kctx, &key, SPNEGO_SESSION_USAGE, NULL,
                         &encrypted, &plain);

    if (err || plain.length < SPNEGO_SESSION_HEADER_SIZE) {
        return NGX_DECLINED;
    }
    p = (const u_char *)plain.data;
    if (ngx_memcmp(p, SPNEGO_SESSION_MAGIC,
                   sizeof(SPNEGO_SESSION_MAGIC) - 1) != 0) {
        return NGX_DECLINED;
    }
    p += sizeof(SPNEGO_SESSION_MAGIC) - 1;
    issued = ngx_http_auth_spnego_session_get_uint(&p, 8);
    expires = ngx_http_auth_spnego_session_get_uint(&p, 8);
    scope_len = ngx_http_auth_spnego_session_get_uint(&p, 2);
    host_len = ngx_http_auth_spnego_session_get_uint(&p, 2);
    user_len = ngx_http_auth_spnego_session_get_uint(&p, 2);

    if (ngx_http_auth_spnego_session_get_uint(&p, 2) != port
        || issued > now || expires <= now || expires <= issued
        || expires - issued > (uint64_t)alcf->session_timeout
        || scope_len != alcf->session_scope.len || host_len != host->len
        || scope_len + host_len + user_len
            != plain.length - SPNEGO_SESSION_HEADER_SIZE
        || ngx_memcmp(p, alcf->session_scope.data, scope_len) != 0
        || ngx_memcmp(p + scope_len, host->data, host_len) != 0) {
        return NGX_DECLINED;
    }
    user->len = user_len;
    user->data = (u_char *)p + scope_len + host_len;
    if (!ngx_http_auth_spnego_session_valid_user(user)) {
        return NGX_DECLINED;
    }
    ctx->session_cookie.len = cookie.len;
    ctx->session_cookie.data = ngx_pstrdup(r->pool, &cookie);
    if (ctx->session_cookie.data == NULL) {
        return NGX_ERROR;
    }
    ctx->session_issued = issued;
    ctx->session_expires = expires;
    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_spnego_accept_session(ngx_http_request_t *r,
                                    ngx_http_auth_spnego_ctx_t *ctx,
                                    ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_str_t user;
    ngx_int_t rc;

    rc = ngx_http_auth_spnego_open_session(r, ctx, alcf, &user);
    if (rc != NGX_OK) {
        spnego_debug0("SPNEGO session miss; using normal authentication");
        return rc == NGX_ERROR
            ? (ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR) : NGX_DECLINED;
    }

    if (!ngx_spnego_authorized_principal(r, &user, alcf)) {
        return (ctx->ret = NGX_HTTP_FORBIDDEN);
    }

    /* Publish only the authenticated identity, not a Basic credential.
     * The indexed variable is also updated after an internal redirect. */
    r->headers_in.user = user;
    ctx->session_authenticated = 1;
    if (ngx_http_auth_spnego_save_login(r, ctx, alcf) != NGX_OK) {
        return (ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR);
    }
    ngx_http_auth_spnego_session_remote_user(r, true);
    spnego_debug0("SPNEGO session authenticated");
    return (ctx->ret = NGX_OK);
}

static void
ngx_http_auth_spnego_issue_session(ngx_http_request_t *r,
                                    ngx_http_auth_spnego_ctx_t *ctx,
                                    ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_str_t *host = &r->headers_in.server, *user = &ctx->user;
    ngx_str_t wire, cookie, value;
    krb5_context kctx;
    krb5_keyblock key;
    krb5_data plain;
    krb5_enc_data encrypted;
    krb5_error_code err;
    size_t wire_len;
    u_char *p;
    ngx_table_elt_t *h;
    uint64_t now = (uint64_t)ngx_time();
    in_port_t port = ngx_http_auth_spnego_session_port(r);

    if (!port || !alcf->protect || !alcf->use_sessions || !alcf->session_key
        || !ctx->alcf || !ctx->alcf->session_key || !r->connection->ssl
        || !ngx_http_auth_spnego_same_string(&alcf->session_scope,
                                             &ctx->alcf->session_scope)
        || ngx_memcmp(alcf->session_key, ctx->alcf->session_key,
                      SPNEGO_SESSION_KEY_SIZE) != 0
        || !host->len || host->len > SPNEGO_SESSION_MAX_HOST
        || !ngx_http_auth_spnego_session_valid_user(user)
        || ctx->session_issued > now || ctx->session_expires <= now
        || ctx->session_expires - ctx->session_issued
           > (uint64_t)alcf->session_timeout
        || !ngx_spnego_authorized_principal(r, user, alcf)) {
        return;
    }
    ngx_memzero(&plain, sizeof(plain));
    plain.length = SPNEGO_SESSION_HEADER_SIZE + alcf->session_scope.len
                   + host->len + user->len;
    plain.data = ngx_pnalloc(r->pool, plain.length);
    if (plain.data == NULL) {
        goto failed;
    }
    p = ngx_cpymem((u_char *)plain.data, SPNEGO_SESSION_MAGIC,
                   sizeof(SPNEGO_SESSION_MAGIC) - 1);
    p = ngx_http_auth_spnego_session_put_uint(p, ctx->session_issued, 8);
    p = ngx_http_auth_spnego_session_put_uint(p, ctx->session_expires, 8);
    p = ngx_http_auth_spnego_session_put_uint(p, alcf->session_scope.len, 2);
    p = ngx_http_auth_spnego_session_put_uint(p, host->len, 2);
    p = ngx_http_auth_spnego_session_put_uint(p, user->len, 2);
    p = ngx_http_auth_spnego_session_put_uint(p, port, 2);
    p = ngx_cpymem(p, alcf->session_scope.data, alcf->session_scope.len);
    p = ngx_cpymem(p, host->data, host->len);
    ngx_memcpy(p, user->data, user->len);

    kctx = ngx_http_auth_spnego_session_context();
    if (kctx == NULL) {
        goto failed;
    }
    err = krb5_c_encrypt_length(kctx, SPNEGO_SESSION_ENCTYPE, plain.length,
                                &wire_len);
    if (err || wire_len > SPNEGO_SESSION_MAX_WIRE) {
        goto failed;
    }
    wire.data = ngx_pnalloc(r->pool, wire_len);
    if (wire.data == NULL) {
        goto failed;
    }
    ngx_http_auth_spnego_session_keyblock(&key, alcf);
    ngx_memzero(&encrypted, sizeof(encrypted));
    encrypted.enctype = SPNEGO_SESSION_ENCTYPE;
    encrypted.ciphertext.data = (char *)wire.data;
    encrypted.ciphertext.length = wire_len;
    err = krb5_c_encrypt(kctx, &key, SPNEGO_SESSION_USAGE, NULL,
                         &plain, &encrypted);
    if (err) {
        goto failed;
    }
    wire.len = encrypted.ciphertext.length;
    cookie.data = ngx_pnalloc(r->pool, ngx_base64_encoded_length(wire.len));
    if (cookie.data == NULL) {
        goto failed;
    }
    ngx_encode_base64url(&cookie, &wire);

    value.len = sizeof(SPNEGO_SESSION_COOKIE
                       "=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=")
                - 1 + cookie.len + NGX_INT64_LEN;
    value.data = ngx_pnalloc(r->pool, value.len);
    if (value.data == NULL) {
        goto failed;
    }
    p = ngx_snprintf(value.data, value.len,
                     SPNEGO_SESSION_COOKIE "=%V; Path=/; Secure; HttpOnly; "
                     "SameSite=Lax; Max-Age=%uL", &cookie,
                     ctx->session_expires - now);
    value.len = p - value.data;

    /* A response carrying a new bearer credential must not be cached.
     * Add a separate header, preserving any upstream Cache-Control. */
    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        goto failed;
    }
    ngx_memzero(h, sizeof(*h));
    h->hash = 1;
    ngx_str_set(&h->key, "Cache-Control");
    ngx_str_set(&h->value, "private, no-store");

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        goto failed;
    }
    ngx_memzero(h, sizeof(*h));
    h->hash = 1;
    ngx_str_set(&h->key, "Set-Cookie");
    h->value = value;
    spnego_debug0("SPNEGO session issued");
    return;

failed:
    /* Failure to establish the optimization must not break a successful
     * Kerberos login; the next request will negotiate as before. */
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                  "SPNEGO session could not be issued");
}
#endif


/* Basic credentials get their own result, including a Basic only challenge
 * on failure. They must not continue into Negotiate authentication. */
static ngx_int_t
ngx_http_auth_spnego_basic_handler(ngx_http_request_t *r,
                                   ngx_http_auth_spnego_ctx_t *ctx,
                                   ngx_http_auth_spnego_loc_conf_t *alcf) {
    if (NGX_OK != ngx_http_auth_spnego_basic(r, ctx, alcf)) {
        spnego_debug0("Basic auth failed");
        if (ngx_http_auth_spnego_headers_basic_only(r, ctx, alcf) ==
            NGX_ERROR) {
            spnego_debug0("Error setting headers");
            return (ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR);
        }

        return (ctx->ret = NGX_HTTP_UNAUTHORIZED);
    }

    if (ngx_http_auth_spnego_save_and_authorize(r, ctx, alcf) != NGX_OK) {
        return ctx->ret;
    }
    spnego_debug0("Basic auth succeeded");
    return (ctx->ret = NGX_OK);
}


/* Keep authentication failure separate from an absent Negotiate token:
 * only a supplied token can produce a Basic only challenge here. */
static ngx_int_t
ngx_http_auth_spnego_gss_handler(ngx_http_request_t *r,
                                 ngx_http_auth_spnego_ctx_t *ctx,
                                 ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_int_t ret;

    spnego_debug0("Client sent a reasonable Negotiate header");
    ret = ngx_http_auth_spnego_auth_user_gss(r, ctx, alcf);
    if (ret == NGX_ERROR) {
        spnego_debug0("GSSAPI failed");
        return (ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR);
    }
    if (ret == NGX_DECLINED) {
        spnego_debug0("GSSAPI failed");
        if (!alcf->allow_basic) {
            return (ctx->ret = NGX_HTTP_FORBIDDEN);
        }
        if (ngx_http_auth_spnego_headers_basic_only(r, ctx, alcf) ==
            NGX_ERROR) {
            spnego_debug0("Error setting headers");
            return (ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR);
        }
        return ngx_http_auth_spnego_unauthorized_by_satisfy(r, ctx);
    }

    if (ngx_http_auth_spnego_save_and_authorize(r, ctx, alcf) != NGX_OK) {
        return ctx->ret;
    }
    spnego_debug0("GSSAPI auth succeeded");
    return ret;
}


static ngx_int_t
ngx_http_auth_spnego_negotiate(ngx_http_request_t *r,
                               ngx_http_auth_spnego_ctx_t *ctx,
                               ngx_http_auth_spnego_loc_conf_t *alcf) {
    ngx_int_t ret;

    /* Basic auth either disabled or not supplied by client */
    spnego_debug0("Detect SPNEGO token");
    ret = ngx_http_auth_spnego_token(r, ctx);
    if (ret == NGX_OK) {
        ret = ngx_http_auth_spnego_gss_handler(r, ctx, alcf);
        if (ret != NGX_OK) {
            return ret;
        }
    }

    switch (ret) {
    case NGX_DECLINED: /* DECLINED, but not yet FORBIDDEN */
        if (ngx_http_auth_spnego_headers(r, ctx, NULL, alcf) == NGX_ERROR) {
            spnego_debug0("Error setting headers");
            ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR;
        } else {
            return ngx_http_auth_spnego_unauthorized_by_satisfy(r, ctx);
        }
        break;
    case NGX_OK:
        ctx->ret = NGX_OK;
        /* WWW-Authenticate: Negotiate <token> is emitted by the output header
         * filter, which runs after nginx's satisfy-any WWW-Authenticate
         * cleanup, so the mutual-auth token survives satisfy any. */
        break;
    case NGX_ERROR:
    default:
        ctx->ret = NGX_HTTP_INTERNAL_SERVER_ERROR;
        break;
    }

    spnego_debug3("SSO auth handling OUT: token.len=%d, head=%d, ret=%d",
                  ctx->token.len, ctx->head, ctx->ret);
    return ctx->ret;
}


static ngx_int_t
ngx_http_auth_spnego_authenticate(ngx_http_request_t *r,
                                  ngx_http_auth_spnego_ctx_t *ctx,
                                  ngx_http_auth_spnego_loc_conf_t *alcf,
                                  bool allow_basic) {
    ngx_int_t ret = NGX_DECLINED;

    spnego_debug3("SSO auth handling IN: token.len=%d, head=%d, ret=%d",
                  ctx->token.len, ctx->head, ctx->ret);

    if (ctx->token.len && ctx->head) {
        spnego_debug1("Found token and head, returning %d", ctx->ret);
        return ctx->ret;
    }
    if (ctx->ret == NGX_OK) {
        spnego_debug0("Already authenticated");
        return NGX_OK;
    }
    spnego_debug0("Begin auth");

#if (SPNEGO_HAVE_SESSIONS)
    if (alcf->use_sessions && r->headers_in.authorization == NULL
        && r->connection->ssl != NULL) {
        ret = ngx_http_auth_spnego_accept_session(r, ctx, alcf);
        if (ret != NGX_DECLINED) {
            return ret;
        }
    }
#endif

    if (allow_basic) {
        spnego_debug0("Detect basic auth");
        ret = ngx_http_auth_basic_user(r);
        if (ret == NGX_OK) {
            spnego_debug0("Basic auth credentials supplied by client");
            /* If basic auth is enabled and basic creds are supplied
             * attempt basic auth.  If we attempt basic auth, we do
             * not fall through to real SPNEGO */
            return ngx_http_auth_spnego_basic_handler(r, ctx, alcf);
        }
    }
    return ngx_http_auth_spnego_negotiate(r, ctx, alcf);
}


/* A fresh attempt preserves any username parsed before this module ran,
 * as on a direct request. Discarding a saved login clears it separately. */
static ngx_http_auth_spnego_ctx_t *
ngx_http_auth_spnego_new_ctx(ngx_http_request_t *r) {
    ngx_http_auth_spnego_ctx_t *ctx;

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_auth_spnego_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }
    ctx->ret = NGX_HTTP_UNAUTHORIZED;
    ngx_http_set_ctx(r, ctx, ngx_http_auth_spnego_module);
    return ctx;
}


/* A changed header discards the saved login permanently. It still provides
 * credentials to public destinations through ngx_http_auth_spnego_saved_ccache.
 * If the header was removed, skip Basic parsing on this attempt: nginx's
 * "no user" mark would prevent a later replacement header from being parsed
 * after another redirect. */
static ngx_int_t
ngx_http_auth_spnego_restore_login(ngx_http_request_t *r,
                                   ngx_http_auth_spnego_ctx_t *ctx,
                                   ngx_http_auth_spnego_loc_conf_t *alcf) {
    if (r->err_status != NGX_HTTP_UNAUTHORIZED) {
        ngx_http_auth_spnego_clear_challenge(r, ctx);
    }
    ctx->redirected = 1;
    ctx->ret = NGX_HTTP_UNAUTHORIZED;
    if (ngx_http_auth_spnego_same_authorization(r, ctx)) {
        ngx_http_set_ctx(r, ctx, ngx_http_auth_spnego_module);
        return ngx_http_auth_spnego_reuse_login(r, ctx, alcf);
    }

    spnego_debug0("Authorization header changed after login");
    ctx->alcf = NULL;
#if (SPNEGO_HAVE_SESSIONS)
    if (ctx->session_authenticated) {
        ngx_http_auth_spnego_session_remote_user(r, false);
    }
#endif
    ngx_str_null(&r->headers_in.user);
    ngx_str_null(&r->headers_in.passwd);
    ctx = ngx_http_auth_spnego_new_ctx(r);
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (r->headers_in.authorization == NULL) {
        return ngx_http_auth_spnego_authenticate(r, ctx, alcf, false);
    }
    return ngx_http_auth_spnego_authenticate(r, ctx, alcf, alcf->allow_basic);
}


static ngx_int_t ngx_http_auth_spnego_handler(ngx_http_request_t *r) {
    ngx_http_auth_spnego_ctx_t *ctx;
    ngx_http_auth_spnego_loc_conf_t *alcf;

    alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_spnego_module);

    if (alcf->protect == 0) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_spnego_module);
    if (ctx == NULL) {
        ctx = ngx_http_auth_spnego_get_ctx(r);
        if (ctx != NULL) {
            return ngx_http_auth_spnego_restore_login(r, ctx, alcf);
        }
        ctx = ngx_http_auth_spnego_new_ctx(r);
        if (ctx == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }
    return ngx_http_auth_spnego_authenticate(r, ctx, alcf, alcf->allow_basic);
}
