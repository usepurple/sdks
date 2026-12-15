/* Internal helpers for the purple C SDK. Not part of the public API. */
#ifndef PURPLE_INTERNAL_H
#define PURPLE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include "purple.h"

/* SHA-256 and SHA-512 (FIPS 180-4). */
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } pp_sha256;
void pp_sha256_init(pp_sha256 *c);
void pp_sha256_update(pp_sha256 *c, const void *data, size_t len);
void pp_sha256_final(pp_sha256 *c, uint8_t out[32]);
typedef struct { uint64_t h[8]; uint64_t len; uint8_t buf[128]; size_t n; } pp_sha512;
void pp_sha512_init(pp_sha512 *c);
void pp_sha512_update(pp_sha512 *c, const void *data, size_t len);
void pp_sha512_final(pp_sha512 *c, uint8_t out[64]);

/* A small JSON reader. */
typedef enum { PJ_NULL, PJ_BOOL, PJ_NUMBER, PJ_STRING, PJ_ARRAY, PJ_OBJECT } pj_type;
typedef struct pj pj;
struct pj {
    pj_type type;
    char *key;      /* set when the value is inside an object */
    char *str;      /* PJ_STRING */
    double num;     /* PJ_NUMBER */
    int boolean;    /* PJ_BOOL */
    pj *child;      /* first child (arrays and objects) */
    pj *next;       /* next sibling */
};
pj *pj_parse(const char *text);            /* NULL if it isn't JSON */
void pj_free(pj *v);
const pj *pj_get(const pj *obj, const char *key);
const char *pj_str(const pj *obj, const char *key);   /* NULL unless a string */
int pj_has_number(const pj *obj, const char *key, double *out);
int pj_is_true(const pj *obj, const char *key);
int pj_is_null(const pj *obj, const char *key);       /* missing counts as null */

/* A growable string. */
typedef struct { char *s; size_t len, cap; } pp_buf;
void pp_buf_add(pp_buf *b, const char *s, size_t n);
void pp_buf_adds(pp_buf *b, const char *s);
void pp_buf_json_string(pp_buf *b, const char *s);   /* quoted and escaped; NULL writes null */
void pp_buf_free(pp_buf *b);

/* Base64 (standard or url-safe, padding optional). Returns the decoded length, or -1. */
long pp_b64_decode(const char *in, uint8_t *out, size_t cap);

/* "2026-12-15T12:00:00.000Z" to seconds since 1970 (UTC). -1 if it isn't a date. */
long long pp_parse_time(const char *iso);
void pp_format_time(long long t, char out[32]);

void pp_only_newer(purple_update *u, const char *installed);

#endif
