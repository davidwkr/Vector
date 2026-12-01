// Anti-detection hygiene: keep this module library's C++ static destructors out of
// libc's global __atexit table.
//
// The Zygisk host dlclose()s this library in every process that is not an injection
// target (see SetAllowUnload -> DLCLOSE_MODULE_LIBRARY). When it does, bionic's
// __cxa_finalize() walks libc's global __atexit array and, for every handler registered
// against this library's DSO handle, runs it and then *blanks the slot* (sets fn =
// nullptr) rather than compacting the array. That leaves a contiguous run of cleared
// entries a detector can read straight out of libc and attribute to "a library that
// loaded and left" — which is exactly the Zygisk exit-handler tell. In an injected
// process the complementary tell appears: dozens of live handlers pointing into a
// library that is not part of the app.
//
// We avoid both by giving this .so its own __cxa_atexit. The C++ ABI emits a call to
// __cxa_atexit(dtor, obj, &__dso_handle) for every static object with a destructor; by
// providing a *hidden* definition of that symbol, every such call inside this library —
// our own translation units plus the statically linked native/, fmt, lsplant, dobby and
// libc++ — binds to it at link time instead of to libc's. The destructors are recorded
// in a small module-local table and run from a .fini_array destructor when the library is
// unloaded, so behaviour is preserved, but libc's global table is never touched and has
// nothing to blank. Hidden visibility keeps the symbol out of this .so's dynamic symbol
// table, so it can never interpose on another library's atexit registrations.
//
// Scope note: only __cxa_atexit is intercepted. Plain atexit() handlers register against
// a null DSO handle, so __cxa_finalize does not blank them on dlclose and they produce no
// contiguous-cleared tell; leaving them on libc keeps this change surgical. ABI-agnostic,
// so it is correct for both arm64 and arm32.

#include <pthread.h>
#include <stdlib.h>

namespace {

struct Handler {
    void (*func)(void *);
    void *arg;
};

// Plain PODs with constant initialization: this file must not itself create any static
// object with a destructor, or it would try to register through the very hook below.
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
Handler *g_handlers = nullptr;
size_t g_count = 0;
size_t g_capacity = 0;
bool g_finalized = false;

}  // namespace

extern "C" {

// Itanium C++ ABI __cxa_atexit. Hidden so only this library's own references bind to it.
__attribute__((visibility("hidden"))) int __cxa_atexit(void (*func)(void *), void *arg,
                                                       void * /* dso_handle */) {
    if (func == nullptr) return 0;

    pthread_mutex_lock(&g_lock);
    if (g_finalized) {
        // The library is already being torn down; a handler registered now would never run.
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    if (g_count == g_capacity) {
        size_t new_capacity = g_capacity ? g_capacity * 2 : 16;
        Handler *grown = static_cast<Handler *>(realloc(g_handlers, new_capacity * sizeof(Handler)));
        if (grown == nullptr) {
            pthread_mutex_unlock(&g_lock);
            return -1;  // __cxa_atexit reports failure with a non-zero return.
        }
        g_handlers = grown;
        g_capacity = new_capacity;
    }
    g_handlers[g_count++] = {func, arg};
    pthread_mutex_unlock(&g_lock);
    return 0;
}

}  // extern "C"

namespace {

// Runs on dlclose via .fini_array — the same moment libc would otherwise have finalized
// this DSO. Drains the table LIFO, matching normal static-destructor ordering. libc's
// __cxa_finalize(&__dso_handle) still runs for this DSO but finds nothing registered
// against it, so no slot is ever blanked.
__attribute__((destructor)) void VectorRunLocalDestructors() {
    pthread_mutex_lock(&g_lock);
    g_finalized = true;
    Handler *handlers = g_handlers;
    size_t count = g_count;
    g_handlers = nullptr;
    g_count = 0;
    g_capacity = 0;
    pthread_mutex_unlock(&g_lock);

    for (size_t i = count; i-- > 0;) {
        handlers[i].func(handlers[i].arg);
    }
    free(handlers);
}

}  // namespace
