#include <stddef.h>
#include <stdio.h>
#include <time.h>
#include <sys/time.h>
#include "mquickjs.h"
extern JSValue mjaculus_dispatch(JSContext*, JSValue*, int, JSValue*, JSValue);
static JSValue mjaculus_callback(JSContext* ctx, JSValue* self, int argc, JSValue* argv, JSValue params) {
    return mjaculus_dispatch(ctx, self, argc, argv, params);
}

static JSValue js_print(JSContext* ctx, JSValue* self, int argc, JSValue* argv) {
    (void)self;
    for (int i = 0; i < argc; ++i) {
        JSCStringBuf buf;
        const char* text = JS_ToCString(ctx, argv[i], &buf);
        if (!text)
            return JS_EXCEPTION;

        if (i)
            putchar(' ');

        fputs(text, stdout);
    }

    putchar('\n');
    return JS_UNDEFINED;
}

static JSValue js_date_now(JSContext* ctx, JSValue* self, int argc, JSValue* argv) {
    (void)self;
    (void)argc;
    (void)argv;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return JS_NewInt64(ctx, (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000);
}

static JSValue js_performance_now(JSContext* ctx, JSValue* self, int argc, JSValue* argv) {
    (void)self;
    (void)argc;
    (void)argv;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return JS_NewInt64(ctx, (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

JSValue js_date_constructor(JSContext* ctx, JSValue* self, int argc, JSValue* argv) {
    (void)self;
    double n;
    if ((argc & ~FRAME_CF_CTOR) == 0) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        return JS_NewDate(ctx, (double)tv.tv_sec * 1000 + tv.tv_usec / 1000);
    }

    if (JS_ToNumber(ctx, &n, argv[0]))
        return JS_EXCEPTION;

    return JS_NewDate(ctx, n);
}
#include "mjaculus_stdlib.h"
const JSSTDLibraryDef* mjaculus_stdlib(void) {
    return &js_stdlib;
}
