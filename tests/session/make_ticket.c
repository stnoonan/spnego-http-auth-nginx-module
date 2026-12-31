/* LOCAL TEST FIXTURE ONLY: MIT private ticket encoding entry points used
 * only to generate a short-lived test ticket for an isolated local service.
 * No production keytab, KDC, or domain credentials are used. */
#include <krb5.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
extern krb5_error_code krb5_encrypt_tkt_part(krb5_context, const krb5_keyblock *, krb5_ticket *);
extern krb5_error_code encode_krb5_ticket(const krb5_ticket *, krb5_data **);
#define CHECK(c) do { krb5_error_code e=(c); if(e){fprintf(stderr,"%s: %s\n",#c,krb5_get_error_message(ctx,e)); exit(1);} } while(0)
int main(int argc,char **argv) {
    krb5_context ctx;
    krb5_keytab kt;
    krb5_ccache cc;
    krb5_keytab_entry entry = {0};
    krb5_enc_tkt_part part = {0};
    krb5_ticket ticket = {0};
    krb5_creds creds = {0};
    krb5_keyblock session = {0};
    krb5_data *encoded = NULL;
    if (argc != 4 && argc != 5) return 2;
    if(krb5_init_context(&ctx)) return 1;
    CHECK(krb5_parse_name(ctx,"HTTP/app.test@SPNEGO.TEST",&ticket.server));
    CHECK(krb5_parse_name(ctx,"TestUser@SPNEGO.TEST",&part.client));
    CHECK(krb5_c_make_random_key(ctx,ENCTYPE_AES256_CTS_HMAC_SHA1_96,&session));
    CHECK(krb5_kt_resolve(ctx,argv[1],&kt));
    if (argc == 5) {
        CHECK(krb5_kt_get_entry(ctx,kt,ticket.server,1,
                              ENCTYPE_AES256_CTS_HMAC_SHA1_96,&entry));
    } else {
        CHECK(krb5_c_make_random_key(ctx,ENCTYPE_AES256_CTS_HMAC_SHA1_96,&entry.key));
        entry.principal=ticket.server;
        entry.vno=1;
        entry.timestamp=time(NULL);
        CHECK(krb5_kt_add_entry(ctx,kt,&entry));
    }
    CHECK(krb5_kt_close(ctx,kt));
    part.session=&session;
    part.transited.tr_type=KRB5_DOMAIN_X500_COMPRESS;
    part.flags=TKT_FLG_INITIAL | TKT_FLG_PRE_AUTH;
    part.times.authtime=part.times.starttime=time(NULL);
    part.times.endtime=part.times.starttime + atoi(argv[3]);
    ticket.enc_part2=&part;
    ticket.enc_part.kvno=1;
    CHECK(krb5_encrypt_tkt_part(ctx,&entry.key,&ticket));
    CHECK(encode_krb5_ticket(&ticket,&encoded));
    creds.client=part.client; creds.server=ticket.server;
    creds.keyblock=session; creds.times=part.times;
    creds.ticket_flags=part.flags; creds.ticket=*encoded;
    CHECK(krb5_cc_resolve(ctx,argv[2],&cc));
    CHECK(krb5_cc_initialize(ctx,cc,part.client));
    CHECK(krb5_cc_store_cred(ctx,cc,&creds));
    CHECK(krb5_cc_close(ctx,cc));
    return 0;
}
