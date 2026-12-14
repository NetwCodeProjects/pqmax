/* Compiled with /Zs and /EP by run.sh to show which rev8_be32 MSVC uses. */
#include "plat_local.h"
#if defined(SLH_SYS_LITTLE_ENDIAN)
#pragma message("SLH_SYS_LITTLE_ENDIAN: defined")
#else
#pragma message("SLH_SYS_LITTLE_ENDIAN: not defined")
#endif
#if defined(__BYTE_ORDER__)
#pragma message("__BYTE_ORDER__: defined")
#else
#pragma message("__BYTE_ORDER__: not defined")
#endif
uint32_t probe(uint32_t x) { return rev8_be32(x); }
