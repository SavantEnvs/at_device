/*
 * The chip's at_socket_<chip>.c as its own translation unit for the response-parser harness
 * (fuzz_resp.c includes at_device_<chip>.c, which shares static names with it).
 * Same rt_container_of() fix as the harnesses: RT-Thread's `&((type *)0)->member` form is flagged by
 * UBSan on every use; this is the same arithmetic through offsetof().
 */
#include <stddef.h>
#include <rtthread.h>

#undef rt_container_of
#define rt_container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

#include CHIP_SOCKET_SRC
