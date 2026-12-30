/*
 * Fuzz harness: modem output (URC lines + the data stream behind them) fed through an AT device
 * class's own URC handlers.
 *
 * The AT client is RT-Thread's real components/net/at/src/at_client.c (line splitting, URC table
 * matching, at_client_obj_recv) and the device registry is the real src/at_device.c; both are
 * #included so the static helpers are reachable. Only the kernel services underneath them are
 * stubbed (mayhem/rtt_shim.c): the "serial device" reads the fuzz input. The chip's own
 * class/<chip>/at_socket_<chip>.c is #included as well, so its static URC table and handlers run.
 *
 * Built once per chip: -DCHIP=<name> -DCHIP_SOCKET_SRC="class/<name>/at_socket_<name>.c".
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <stddef.h>
#include <rtthread.h>

/* RT-Thread's rt_container_of() computes the member offset as `&((type *)0)->member`, which UBSan
 * reports as a null member access on every list walk. Same arithmetic, via offsetof(). */
#undef rt_container_of
#define rt_container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

#include "at_client.c"
#include "at_device.c"
#include CHIP_SOCKET_SRC

#include "rtt_shim.h"

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
#define CHIP_SOCKET_INIT CAT(CHIP, _socket_init)
#define CHIP_CLASS_REGISTER CAT(CHIP, _socket_class_register)
#define CHIP_SET_EVT_CB CAT(CHIP, _socket_set_event_cb)

#define RECV_LINE_BUFSZ 512
#define USER_DATA_SZ 4096

static struct rt_device g_serial;
static struct at_client g_client;
static struct at_device g_device;
static struct at_device_class g_class;
static struct netdev g_netdev;
static char g_user_data[USER_DATA_SZ];
static char g_user_data_init[USER_DATA_SZ];

/* Stands in for at_socket.c's event callback: it owns the buffer it is handed. */
static volatile unsigned g_sink;
static void on_socket_event(struct at_socket *socket, at_socket_evt_t event, const char *buff, size_t bfsz)
{
    (void)socket;
    if (event == AT_SOCKET_EVT_RECV && buff != NULL)
    {
#ifdef URC_SELFTEST
        printf("recv len=%zu data=%.*s\n", bfsz, (int)bfsz, buff);
#endif
        /* the callback contract: buff holds bfsz valid bytes */
        for (size_t i = 0; i < bfsz; i++)
            g_sink += (unsigned char)buff[i];
        rt_free((void *)buff);
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    strcpy(g_serial.parent.name, "uart2");
    g_client.device = &g_serial;
    g_client.recv_bufsz = RECV_LINE_BUFSZ;
    g_client.recv_line_buf = calloc(1, RECV_LINE_BUFSZ);
    g_client.end_sign = 0;

    CHIP_CLASS_REGISTER(&g_class);
    at_device_class_register(&g_class, 1);
    strcpy(g_device.name, "dev0");
    g_device.class = &g_class;
    g_device.client = &g_client;
    g_device.netdev = &g_netdev;
    g_device.is_init = RT_TRUE;
    g_device.sockets = calloc(g_class.socket_num ? g_class.socket_num : 1, sizeof(struct at_socket));
    g_device.user_data = g_user_data;
    rt_slist_append(&at_device_list, &g_device.list);

    CHIP_SOCKET_INIT(&g_device); /* registers the chip's URC table on the client */
    CHIP_SET_EVT_CB(AT_SOCKET_EVT_RECV, on_socket_event);
    CHIP_SET_EVT_CB(AT_SOCKET_EVT_CLOSED, on_socket_event);
    memcpy(g_user_data_init, g_user_data, USER_DATA_SZ);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char ch = 0, last_ch = 0;
    rt_bool_t is_full = RT_FALSE;

    memcpy(g_user_data, g_user_data_init, USER_DATA_SZ);
    rtt_shim_set_input(data, size);

    memset(g_client.recv_line_buf, 0, g_client.recv_bufsz);
    g_client.recv_line_len = 0;

    /* The body of at_client.c:at_recv_readline() + client_parser(), one pass over the stream. */
    while (RT_EOK == at_client_getchar(&g_client, &ch))
    {
        if (g_client.recv_line_len < g_client.recv_bufsz)
            g_client.recv_line_buf[g_client.recv_line_len++] = ch;
        else
            is_full = RT_TRUE;

        g_client.urc = get_urc_obj(&g_client);
        if (g_client.urc != RT_NULL || (ch == '\n' && last_ch == '\r'))
        {
            if (!is_full && g_client.urc != RT_NULL && g_client.urc->func != RT_NULL)
                g_client.urc->func(&g_client, g_client.recv_line_buf, g_client.recv_line_len);
            g_client.urc = RT_NULL;
            memset(g_client.recv_line_buf, 0, g_client.recv_bufsz);
            g_client.recv_line_len = 0;
            is_full = RT_FALSE;
            last_ch = 0;
            continue;
        }
        last_ch = ch;
    }
    return 0;
}

#ifdef URC_SELFTEST
/* Functional oracle (mayhem/test.sh): feed one file of modem output and print what the chip's
 * handlers delivered to the socket layer. Built with the project's normal flags, no sanitizers. */
int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return 2;
    static uint8_t buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    LLVMFuzzerInitialize(NULL, NULL);
    LLVMFuzzerTestOneInput(buf, n);
    return 0;
}
#endif
