/* SHA-2, JSON, base64 and dates for the purple C SDK. Plain C99, no dependencies. */
#include "purple_internal.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ---------------------------------------------------------------------------------------------------------------- */
/* SHA-256 */

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(pp_sha256 *c, const uint8_t *p) {
    uint32_t w[64], a, b, d, e, f, g, h, cc, t1, t2;
    int i;
    for (i = 0; i < 16; i++) w[i] = (uint32_t)p[i*4] << 24 | (uint32_t)p[i*4+1] << 16 | (uint32_t)p[i*4+2] << 8 | p[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i-15], 7) ^ ROR32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR32(w[i-2], 17) ^ ROR32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
void pp_sha256_init(pp_sha256 *c) {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}
void pp_sha256_update(pp_sha256 *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    c->len += len;
    while (len) {
        size_t take = 64 - c->n < len ? 64 - c->n : len;
        memcpy(c->buf + c->n, p, take); c->n += take; p += take; len -= take;
        if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
    }
}
void pp_sha256_final(pp_sha256 *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0, lenb[8];
    int i;
    pp_sha256_update(c, &pad, 1);
    while (c->n != 56) pp_sha256_update(c, &z, 1);
    for (i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56 - 8 * i));
    pp_sha256_update(c, lenb, 8);
    for (i = 0; i < 8; i++) { out[i*4] = (uint8_t)(c->h[i] >> 24); out[i*4+1] = (uint8_t)(c->h[i] >> 16); out[i*4+2] = (uint8_t)(c->h[i] >> 8); out[i*4+3] = (uint8_t)c->h[i]; }
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* SHA-512 */

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL,0x142929670a0e6e70ULL,0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,0xca273eceea26619cULL,0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL};
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha512_block(pp_sha512 *c, const uint8_t *p) {
    uint64_t w[80], a, b, cc, d, e, f, g, h, t1, t2;
    int i, j;
    for (i = 0; i < 16; i++) { w[i] = 0; for (j = 0; j < 8; j++) w[i] = w[i] << 8 | p[i*8+j]; }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = ROR64(w[i-15], 1) ^ ROR64(w[i-15], 8) ^ (w[i-15] >> 7);
        uint64_t s1 = ROR64(w[i-2], 19) ^ ROR64(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 80; i++) {
        t1 = h + (ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41)) + ((e & f) ^ (~e & g)) + K512[i] + w[i];
        t2 = (ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}
void pp_sha512_init(pp_sha512 *c) {
    static const uint64_t iv[8] = {0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
                                   0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}
void pp_sha512_update(pp_sha512 *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    c->len += len;
    while (len) {
        size_t take = 128 - c->n < len ? 128 - c->n : len;
        memcpy(c->buf + c->n, p, take); c->n += take; p += take; len -= take;
        if (c->n == 128) { sha512_block(c, c->buf); c->n = 0; }
    }
}
void pp_sha512_final(pp_sha512 *c, uint8_t out[64]) {
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0, lenb[16] = {0};
    int i, j;
    pp_sha512_update(c, &pad, 1);
    while (c->n != 112) pp_sha512_update(c, &z, 1);
    for (i = 0; i < 8; i++) lenb[8 + i] = (uint8_t)(bits >> (56 - 8 * i));
    pp_sha512_update(c, lenb, 16);
    for (i = 0; i < 8; i++) for (j = 0; j < 8; j++) out[i*8+j] = (uint8_t)(c->h[i] >> (56 - 8 * j));
}

/* ---------------------------------------------------------------------------------------------------------------- */
/* JSON */

typedef struct { const char *p; int depth; } pj_in;
static void pj_ws(pj_in *in) { while (*in->p == ' ' || *in->p == '\t' || *in->p == '\n' || *in->p == '\r') in->p++; }
static pj *pj_value(pj_in *in);

static void put_utf8(pp_buf *b, unsigned long cp) {
    char t[4];
    if (cp < 0x80) { t[0] = (char)cp; pp_buf_add(b, t, 1); }
    else if (cp < 0x800) { t[0] = (char)(0xC0 | cp >> 6); t[1] = (char)(0x80 | (cp & 0x3F)); pp_buf_add(b, t, 2); }
    else if (cp < 0x10000) { t[0] = (char)(0xE0 | cp >> 12); t[1] = (char)(0x80 | (cp >> 6 & 0x3F)); t[2] = (char)(0x80 | (cp & 0x3F)); pp_buf_add(b, t, 3); }
    else { t[0] = (char)(0xF0 | cp >> 18); t[1] = (char)(0x80 | (cp >> 12 & 0x3F)); t[2] = (char)(0x80 | (cp >> 6 & 0x3F)); t[3] = (char)(0x80 | (cp & 0x3F)); pp_buf_add(b, t, 4); }
}
static int hex4(const char *p, unsigned long *out) {
    int i; unsigned long v = 0;
    for (i = 0; i < 4; i++) {
        char c = p[i]; v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned long)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned long)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned long)(c - 'A' + 10);
        else return 0;
    }
    *out = v; return 1;
}
static char *pj_string(pj_in *in) {
    pp_buf b = {0};
    if (*in->p != '"') return NULL;
    in->p++;
    while (*in->p && *in->p != '"') {
        if ((unsigned char)*in->p < 0x20) { pp_buf_free(&b); return NULL; }
        if (*in->p == '\\') {
            char e = *++in->p;
            unsigned long cp;
            switch (e) {
                case '"': pp_buf_add(&b, "\"", 1); break;
                case '\\': pp_buf_add(&b, "\\", 1); break;
                case '/': pp_buf_add(&b, "/", 1); break;
                case 'b': pp_buf_add(&b, "\b", 1); break;
                case 'f': pp_buf_add(&b, "\f", 1); break;
                case 'n': pp_buf_add(&b, "\n", 1); break;
                case 'r': pp_buf_add(&b, "\r", 1); break;
                case 't': pp_buf_add(&b, "\t", 1); break;
                case 'u':
                    if (!hex4(in->p + 1, &cp)) { pp_buf_free(&b); return NULL; }
                    in->p += 4;
                    if (cp >= 0xD800 && cp < 0xDC00 && in->p[1] == '\\' && in->p[2] == 'u') {
                        unsigned long lo;
                        if (hex4(in->p + 3, &lo) && lo >= 0xDC00 && lo < 0xE000) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); in->p += 6; }
                    }
                    put_utf8(&b, cp);
                    break;
                default: pp_buf_free(&b); return NULL;
            }
            in->p++;
        } else { pp_buf_add(&b, in->p, 1); in->p++; }
    }
    if (*in->p != '"') { pp_buf_free(&b); return NULL; }
    in->p++;
    if (!b.s) { b.s = (char *)calloc(1, 1); }
    return b.s;
}
static pj *pj_new(pj_type t) { pj *v = (pj *)calloc(1, sizeof(pj)); if (v) v->type = t; return v; }
static pj *pj_value(pj_in *in) {
    pj *v = NULL;
    pj_ws(in);
    if (++in->depth > 64) return NULL;
    if (*in->p == '{' || *in->p == '[') {
        char close = *in->p == '{' ? '}' : ']';
        pj *last = NULL;
        v = pj_new(*in->p == '{' ? PJ_OBJECT : PJ_ARRAY);
        if (!v) return NULL;
        in->p++; pj_ws(in);
        if (*in->p == close) { in->p++; in->depth--; return v; }
        for (;;) {
            char *key = NULL;
            pj *item;
            pj_ws(in);
            if (v->type == PJ_OBJECT) {
                key = pj_string(in);
                if (!key) { pj_free(v); return NULL; }
                pj_ws(in);
                if (*in->p != ':') { free(key); pj_free(v); return NULL; }
                in->p++;
            }
            item = pj_value(in);
            if (!item) { free(key); pj_free(v); return NULL; }
            item->key = key;
            if (last) last->next = item; else v->child = item;
            last = item;
            pj_ws(in);
            if (*in->p == ',') { in->p++; continue; }
            if (*in->p == close) { in->p++; break; }
            pj_free(v); return NULL;
        }
    } else if (*in->p == '"') {
        v = pj_new(PJ_STRING);
        if (v && !(v->str = pj_string(in))) { free(v); v = NULL; }
    } else if (!strncmp(in->p, "true", 4)) { v = pj_new(PJ_BOOL); if (v) v->boolean = 1; in->p += 4; }
    else if (!strncmp(in->p, "false", 5)) { v = pj_new(PJ_BOOL); in->p += 5; }
    else if (!strncmp(in->p, "null", 4)) { v = pj_new(PJ_NULL); in->p += 4; }
    else if (*in->p == '-' || (*in->p >= '0' && *in->p <= '9')) {
        char *end;
        double d = strtod(in->p, &end);
        if (end == in->p) return NULL;
        v = pj_new(PJ_NUMBER);
        if (v) v->num = d;
        in->p = end;
    }
    in->depth--;
    return v;
}
pj *pj_parse(const char *text) {
    pj_in in;
    pj *v;
    if (!text) return NULL;
    in.p = text; in.depth = 0;
    v = pj_value(&in);
    if (!v) return NULL;
    pj_ws(&in);
    if (*in.p) { pj_free(v); return NULL; }
    return v;
}
void pj_free(pj *v) {
    while (v) {
        pj *n = v->next;
        pj_free(v->child);
        free(v->key); free(v->str); free(v);
        v = n;
    }
}
const pj *pj_get(const pj *obj, const char *key) {
    const pj *c;
    if (!obj || obj->type != PJ_OBJECT) return NULL;
    for (c = obj->child; c; c = c->next) if (c->key && !strcmp(c->key, key)) return c;
    return NULL;
}
const char *pj_str(const pj *obj, const char *key) { const pj *v = pj_get(obj, key); return v && v->type == PJ_STRING ? v->str : NULL; }
int pj_has_number(const pj *obj, const char *key, double *out) { const pj *v = pj_get(obj, key); if (v && v->type == PJ_NUMBER) { if (out) *out = v->num; return 1; } return 0; }
int pj_is_true(const pj *obj, const char *key) { const pj *v = pj_get(obj, key); return v && v->type == PJ_BOOL && v->boolean; }
int pj_is_null(const pj *obj, const char *key) { const pj *v = pj_get(obj, key); return !v || v->type == PJ_NULL; }

/* ---------------------------------------------------------------------------------------------------------------- */
/* Strings */

void pp_buf_add(pp_buf *b, const char *s, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 256;
        char *t;
        while (cap < b->len + n + 1) cap *= 2;
        t = (char *)realloc(b->s, cap);
        if (!t) return;
        b->s = t; b->cap = cap;
    }
    memcpy(b->s + b->len, s, n);
    b->len += n;
    b->s[b->len] = 0;
}
void pp_buf_adds(pp_buf *b, const char *s) { pp_buf_add(b, s, strlen(s)); }
void pp_buf_json_string(pp_buf *b, const char *s) {
    if (!s) { pp_buf_adds(b, "null"); return; }
    pp_buf_add(b, "\"", 1);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"') pp_buf_adds(b, "\\\"");
        else if (c == '\\') pp_buf_adds(b, "\\\\");
        else if (c < 0x20) { char t[8]; snprintf(t, sizeof t, "\\u%04x", c); pp_buf_adds(b, t); }
        else pp_buf_add(b, (const char *)&c, 1);
    }
    pp_buf_add(b, "\"", 1);
}
void pp_buf_free(pp_buf *b) { free(b->s); b->s = NULL; b->len = b->cap = 0; }

long pp_b64_decode(const char *in, uint8_t *out, size_t cap) {
    uint32_t acc = 0; int bits = 0; size_t n = 0;
    for (; *in; in++) {
        int v; char c = *in;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+' || c == '-') v = 62;
        else if (c == '/' || c == '_') v = 63;
        else if (c == '=' || c == ' ' || c == '\n' || c == '\r') continue;
        else return -1;
        acc = acc << 6 | (uint32_t)v; bits += 6;
        if (bits >= 8) { bits -= 8; if (n >= cap) return -1; out[n++] = (uint8_t)(acc >> bits); }
    }
    return (long)n;
}

/* Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm). */
static long long days_from_civil(long long y, unsigned m, unsigned d) {
    long long era; unsigned yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long long)doe - 719468;
}
long long pp_parse_time(const char *s) {
    int y, mo, d, h = 0, mi = 0, se = 0;
    if (!s || sscanf(s, "%4d-%2d-%2d", &y, &mo, &d) != 3) return -1;
    if (s[10] == 'T' || s[10] == ' ') sscanf(s + 11, "%2d:%2d:%2d", &h, &mi, &se);
    if (mo < 1 || mo > 12 || d < 1 || d > 31) return -1;
    return days_from_civil(y, (unsigned)mo, (unsigned)d) * 86400 + h * 3600 + mi * 60 + se;
}
void pp_format_time(long long t, char out[32]) {
    long long z = t / 86400 + 719468, era, s = t % 86400;
    unsigned doe, yoe, doy, mp, d, m;
    long long y;
    if (s < 0) { s += 86400; z--; }
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = (unsigned)(z - era * 146097);
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = (long long)yoe + era * 400;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y += m <= 2;
    snprintf(out, 32, "%04d-%02u-%02uT%02d:%02d:%02d.000Z", (int)(y % 10000), m % 100, d % 100, (int)(s / 3600) % 100, (int)(s / 60 % 60), (int)(s % 60));
}
