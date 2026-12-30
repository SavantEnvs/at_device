/*
 * RT-Thread kernel services for a Linux host: just enough for the real AT client (at_client.c,
 * at_utils.c) and the at_device classes to run single-threaded under a fuzzer. The serial device
 * serves the fuzz input; blocking primitives never block (events/semaphores time out at once).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rtthread.h>
#include <rtdevice.h>
#include <rthw.h>
#include <at_socket.h>
#include <netdev.h>

#include "rtt_shim.h"

static const uint8_t *g_in;
static size_t g_in_len, g_in_pos, g_eof_reads;

void rtt_shim_set_input(const uint8_t *data, size_t size)
{
    g_in = data;
    g_in_len = size;
    g_in_pos = 0;
    g_eof_reads = 0;
}

rt_ssize_t rt_device_read(rt_device_t dev, rt_off_t pos, void *buffer, rt_size_t size)
{
    (void)dev;
    (void)pos;
    size_t avail = g_in_len - g_in_pos;
    size_t n = size < avail ? size : avail;
    if (n)
    {
        memcpy(buffer, g_in + g_in_pos, n);
        g_in_pos += n;
    }
    else if (++g_eof_reads > (1u << 20))
    {
        /* The serial stream has been exhausted for a million reads in a row: a driver loop that is
         * draining a bogus (negative-as-unsigned) length and never ends. A real device would stall here
         * forever; report it as a crash so it is a recorded defect, not a silent timeout. */
        fprintf(stderr, "stall: driver keeps reading an exhausted modem stream (drain loop with a bogus length)\n");
        abort();
    }
    return (rt_ssize_t)n;
}

rt_ssize_t rt_device_write(rt_device_t dev, rt_off_t pos, const void *buffer, rt_size_t size)
{
    (void)dev; (void)pos; (void)buffer;
    return (rt_ssize_t)size;
}

rt_err_t rt_device_control(rt_device_t dev, int cmd, void *arg)
{
    (void)dev; (void)cmd; (void)arg;
    return RT_EOK;
}

/* An RT-Thread heap is a fixed small region: a request that cannot fit returns NULL, as on a device
 * (the handlers check for it). Model that with a cap instead of letting the host heap say yes/abort. */
#define RTT_HEAP_LIMIT (1u << 20)
void *rt_malloc(rt_size_t size) { return size > RTT_HEAP_LIMIT ? NULL : malloc(size); }
void *rt_calloc(rt_size_t count, rt_size_t size)
{
    if (size && count > RTT_HEAP_LIMIT / size) return NULL;
    return calloc(count, size);
}
void *rt_realloc(void *ptr, rt_size_t size) { return size > RTT_HEAP_LIMIT ? NULL : realloc(ptr, size); }
void rt_free(void *ptr) { free(ptr); }

rt_base_t rt_hw_interrupt_disable(void) { return 0; }
void rt_hw_interrupt_enable(rt_base_t level) { (void)level; }

rt_tick_t rt_tick_from_millisecond(rt_int32_t ms) { return ms < 0 ? RT_WAITING_FOREVER : (rt_tick_t)ms; }
rt_tick_t rt_tick_get(void) { return 0; }
rt_err_t rt_thread_mdelay(rt_int32_t ms) { (void)ms; return RT_EOK; }

rt_err_t rt_mutex_init(rt_mutex_t m, const char *name, rt_uint8_t flag) { (void)m; (void)name; (void)flag; return RT_EOK; }
rt_err_t rt_mutex_take(rt_mutex_t m, rt_int32_t t) { (void)m; (void)t; return RT_EOK; }
rt_err_t rt_mutex_release(rt_mutex_t m) { (void)m; return RT_EOK; }
rt_err_t rt_event_init(rt_event_t e, const char *name, rt_uint8_t flag) { (void)e; (void)name; (void)flag; return RT_EOK; }
rt_err_t rt_event_send(rt_event_t e, rt_uint32_t set) { (void)e; (void)set; return RT_EOK; }
/* Nothing else produces data: waiting for more always times out. */
rt_err_t rt_event_recv(rt_event_t e, rt_uint32_t set, rt_uint8_t opt, rt_int32_t t, rt_uint32_t *recved)
{
    (void)e; (void)set; (void)opt; (void)t;
    if (recved) *recved = 0;
    return -RT_ETIMEOUT;
}

int rt_snprintf(char *buf, rt_size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}
int rt_vsnprintf(char *buf, rt_size_t size, const char *fmt, va_list ap) { return vsnprintf(buf, size, fmt, ap); }
int rt_sprintf(char *buf, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = vsprintf(buf, fmt, ap);
    va_end(ap);
    return r;
}

/* ---- libc-backed rt_* string/memory helpers ---- */
void *rt_memset(void *s, int c, rt_ubase_t n) { return memset(s, c, n); }
void *rt_memcpy(void *d, const void *s, rt_ubase_t n) { return memcpy(d, s, n); }
void *rt_memmove(void *d, const void *s, rt_size_t n) { return memmove(d, s, n); }
rt_int32_t rt_memcmp(const void *a, const void *b, rt_ubase_t n) { return memcmp(a, b, n); }
rt_size_t rt_strlen(const char *s) { return strlen(s); }
rt_int32_t rt_strcmp(const char *a, const char *b) { return strcmp(a, b); }
rt_int32_t rt_strncmp(const char *a, const char *b, rt_size_t n) { return strncmp(a, b, n); }
char *rt_strstr(const char *a, const char *b) { return strstr(a, b); }
char *rt_strncpy(char *d, const char *s, rt_size_t n) { return strncpy(d, s, n); }

/* ---- kernel objects only reached from at_client_init()/deInit(), never from a URC handler ---- */
rt_device_t rt_device_find(const char *name) { (void)name; return RT_NULL; }
rt_err_t rt_device_open(rt_device_t dev, rt_uint16_t oflag) { (void)dev; (void)oflag; return -RT_ERROR; }
rt_err_t rt_device_close(rt_device_t dev) { (void)dev; return RT_EOK; }
rt_err_t rt_device_set_rx_indicate(rt_device_t dev, rt_err_t (*ind)(rt_device_t, rt_size_t))
{
    (void)dev; (void)ind;
    return RT_EOK;
}
rt_thread_t rt_thread_create(const char *name, void (*entry)(void *), void *p, rt_uint32_t ss, rt_uint8_t pr, rt_uint32_t tick)
{
    (void)name; (void)entry; (void)p; (void)ss; (void)pr; (void)tick;
    return RT_NULL;
}
rt_err_t rt_thread_startup(rt_thread_t t) { (void)t; return RT_EOK; }
rt_err_t rt_thread_delete(rt_thread_t t) { (void)t; return RT_EOK; }
rt_thread_t rt_thread_self(void) { return RT_NULL; }
rt_err_t rt_event_detach(rt_event_t e) { (void)e; return RT_EOK; }
rt_err_t rt_mutex_detach(rt_mutex_t m) { (void)m; return RT_EOK; }
rt_event_t rt_event_create(const char *name, rt_uint8_t flag) { (void)name; (void)flag; return RT_NULL; }

/* ---- services other RT-Thread components / class files provide, not reached by data-driven paths ---- */
rt_err_t rt_thread_delay(rt_tick_t tick) { (void)tick; return RT_EOK; }
/* at_socket.c's table lookup: no sockets are open in the harness. */
struct at_socket *at_get_socket(int socket) { (void)socket; return RT_NULL; }
/* esp8266/esp32 query the module firmware version over AT; report "unknown" (weak: the response-parser
 * targets link the real one from at_device_<chip>.c). */
__attribute__((weak)) unsigned int esp8266_get_at_version(void) { return 0; }
__attribute__((weak)) unsigned int esp32_get_at_version(void) { return 0; }

/* pin driver: the modules' power/reset pins do nothing on the host. */
void rt_pin_mode(rt_base_t pin, rt_uint8_t mode) { (void)pin; (void)mode; }
void rt_pin_write(rt_base_t pin, rt_ssize_t value) { (void)pin; (void)value; }
/* A status pin the module drives: reads alternate low/high, so the classes' "wait for the module to
 * power up / down" loops finish after at most two reads. Reset per input (rtt_shim_reset). */
static unsigned g_pin_reads;
void rtt_shim_reset(void) { g_pin_reads = 0; }
rt_ssize_t rt_pin_read(rt_base_t pin) { (void)pin; return (g_pin_reads++ & 1) ? 1 : 0; }
/* threads are never created in the harness (rt_thread_create fails): nothing is found by name. */
rt_thread_t rt_thread_find(char *name) { (void)name; return RT_NULL; }

/* netdev core (components/net/netdev/src/netdev.c needs the whole SAL/DFS stack): just the state the
 * classes set. netdev_ipaddr.c (inet_aton & co. as the classes call it) is the real RT-Thread file. */
struct netdev *netdev_list = NULL, *netdev_default = NULL;
static struct netdev g_registered;
struct netdev *netdev_get_by_name(const char *name) { (void)name; return NULL; }
int netdev_register(struct netdev *netdev, const char *name, void *user_data)
{
    (void)name; netdev->user_data = user_data; return 0;
}
void netdev_low_level_set_ipaddr(struct netdev *n, const ip_addr_t *a) { n->ip_addr = *a; }
void netdev_low_level_set_dns_server(struct netdev *n, uint8_t i, const ip_addr_t *a)
{
    if (i < NETDEV_DNS_SERVERS_NUM) n->dns_servers[i] = *a;
}
void netdev_low_level_set_status(struct netdev *n, rt_bool_t up) { if (up) n->flags |= NETDEV_FLAG_UP; else n->flags &= ~NETDEV_FLAG_UP; }
void netdev_low_level_set_link_status(struct netdev *n, rt_bool_t up) { if (up) n->flags |= NETDEV_FLAG_LINK_UP; else n->flags &= ~NETDEV_FLAG_LINK_UP; }
void netdev_low_level_set_dhcp_status(struct netdev *n, rt_bool_t en) { if (en) n->flags |= NETDEV_FLAG_DHCP; else n->flags &= ~NETDEV_FLAG_DHCP; }

/* system workqueue: one pending item, run by the harness (rtt_shim_run_work) instead of a thread. */
static struct rt_work *g_pending_work;
void rt_work_init(struct rt_work *work, void (*func)(struct rt_work *, void *), void *data)
{
    memset(work, 0, sizeof(*work));
    work->work_func = func;
    work->work_data = data;
}
rt_err_t rt_work_submit(struct rt_work *work, rt_tick_t ticks) { (void)ticks; g_pending_work = work; return RT_EOK; }
rt_err_t rt_work_cancel(struct rt_work *work) { if (g_pending_work == work) g_pending_work = NULL; return RT_EOK; }
void rtt_shim_run_work(void)
{
    struct rt_work *w = g_pending_work;
    g_pending_work = NULL;
    if (w && w->work_func) w->work_func(w, w->work_data);
}
void netdev_low_level_set_netmask(struct netdev *n, const ip_addr_t *a) { n->netmask = *a; }
void netdev_low_level_set_gw(struct netdev *n, const ip_addr_t *a) { n->gw = *a; }
