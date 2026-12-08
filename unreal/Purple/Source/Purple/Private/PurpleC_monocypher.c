/* purple's C library, compiled into the plugin. The source is in purple_c/ (a copy of the SDKs' c/ folder);
 * it's included here, with the engine's warnings set aside, so it builds as plain C. */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#if defined(_MSC_VER)
#pragma warning(push, 0)
#elif defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Weverything"
#endif
#include "purple_c/vendor/monocypher/monocypher.c.inl"
#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__clang__)
#pragma clang diagnostic pop
#endif
