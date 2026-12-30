/*
 * Fuzz harness: the AT *response* parsers of an AT device class. The modem's answers to the class's
 * own commands (AT+CSQ, AT+CIMI, AT+GSN, AT+QIACT?, DNS config, ping, socket send/connect) come from
 * the fuzz bytes, and the class's real code parses them: <chip>_init_thread_entry() via
 * <chip>_net_init(), <chip>_netdev_set_info(), <chip>_netdev_ping(), and the socket ops'
 * connect/send/close/domain_resolve.
 *
 * RT-Thread's real at_client.c (at_resp_parse_line_args*, at_resp_get_line*, at_create_resp,
 * at_resp_set_info) and the real src/at_device.c are #included. The only replaced pieces are the
 * ones that talk to a live modem: at_obj_exec_cmd() collects response lines from the fuzz stream with
 * the same line/buffer/OK/ERROR rules as the client's own parser thread (client_parser()), and
 * at_client_obj_wait_connect() reports that the modem answered the "AT" handshake.
 *
 * Built per chip: -DCHIP=<name> -DCHIP_DEVICE_SRC="class/<n>/at_device_<n>.c"
 *   [-DHAVE_SET_INFO] [-DHAVE_PING]; class/<n>/at_socket_<n>.c is linked as its own object
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <stdarg.h>
/* netdev's ping op is part of struct netdev_ops only when the shell is configured (finsh.h is a stub). */
#define RT_USING_FINSH
#include <rtthread.h>
#include <rtdevice.h>
#include <at.h>

#undef rt_container_of
#define rt_container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))

#define at_obj_exec_cmd at_obj_exec_cmd_real
#define at_client_obj_wait_connect at_client_obj_wait_connect_real
#include "at_client.c"
#undef at_obj_exec_cmd
#undef at_client_obj_wait_connect

#include "at_device.c"
#include CHIP_DEVICE_SRC
/* the chip's at_socket_<chip>.c is a separate translation unit: it shares static names with the above */

#include "rtt_shim.h"

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
#define CHIP_CLASS_REGISTER CAT(CHIP, _socket_class_register)
#define CHIP_INIT_THREAD CAT(CHIP, _init_thread_entry)
#define CHIP_SET_INFO CAT(CHIP, _netdev_set_info)
#define CHIP_PING CAT(CHIP, _netdev_ping)

#define RECV_LINE_BUFSZ 512

/* ---- the modem: serves response lines from the fuzz input ---- */
static const uint8_t *g_in;
static size_t g_in_len, g_in_pos;
/* The fuzz input is the modem's answers for a whole session: one NUL-terminated chunk per operation
 * (init, netdev info, ping, connect, send, resolve, close), so each parser gets its own transcript.
 * AT text never contains NUL, so it is a safe separator; a missing chunk is a silent modem. */
static const uint8_t *g_all;
static size_t g_all_len, g_all_pos;

static void modem_next_chunk(void)
{
    size_t end = g_all_pos;
    while (end < g_all_len && g_all[end] != 0) end++;
#ifdef RESP_TRACE
    fprintf(stderr, "PHASE\n");
#endif
    g_in = g_all + g_all_pos;
    g_in_len = end - g_all_pos;
    g_in_pos = 0;
    g_all_pos = end < g_all_len ? end + 1 : end;
}

/* One line as at_recv_readline() delivers it: up to and including "\r\n". Lines longer than the
 * client's line buffer are dropped, as the client does (is_full). Returns length, 0 at end of stream. */
static size_t modem_readline(char *line)
{ /* line has room for RECV_LINE_BUFSZ bytes */
    size_t len = 0;
    int full = 0;
    char last = 0;
    while (g_in_pos < g_in_len)
    {
        char ch = (char)g_in[g_in_pos++];
        if (len < RECV_LINE_BUFSZ) line[len++] = ch; else full = 1;
        if (ch == '\n' && last == '\r')
        {
            if (full) { len = 0; full = 0; last = 0; continue; }
            return len;
        }
        last = ch;
    }
    return 0;
}

/* Same response collection as client_parser() in at_client.c, fed from the stream. */
#define MAX_SILENT 64
static unsigned g_silent;

int at_obj_exec_cmd(at_client_t client, at_response_t resp, const char *cmd_expr, ...)
{
    char line[RECV_LINE_BUFSZ + 8]; /* zero-padded, like the client's zeroed recv_line_buf */
    int status = AT_RESP_OK;
    size_t len;

    (void)client;
#ifdef RESP_TRACE
    fprintf(stderr, "CMD %s (resp %s line_num=%zu)\n", cmd_expr, resp ? "yes" : "no", resp ? (size_t)resp->line_num : 0);
#endif
    if (resp == RT_NULL)
        return RT_EOK;
    resp->buf_len = 0;
    resp->line_counts = 0;
    while ((len = modem_readline(line)) > 0)
    {
        memset(line + len, 0, 8);
        line[len - 1] = '\0';
        if (resp->buf_len + len < resp->buf_size)
        {
            memcpy(resp->buf + resp->buf_len, line, len);
            resp->buf_len += len;
            resp->line_counts++;
        }
        else
            status = AT_RESP_BUFF_FULL;
        if (memcmp(line, AT_RESP_END_OK, strlen(AT_RESP_END_OK)) == 0 && resp->line_num == 0)
            status = AT_RESP_OK;
        else if (strstr(line, AT_RESP_END_ERROR) || memcmp(line, AT_RESP_END_FAIL, strlen(AT_RESP_END_FAIL)) == 0)
            status = AT_RESP_ERROR;
        else if (resp->line_counts == resp->line_num && resp->line_num)
            status = AT_RESP_OK;
        else
            continue;
        return status == AT_RESP_OK ? RT_EOK : -RT_ERROR;
    }
    /* The modem went quiet. The classes wait for a silent modem with unbounded retry loops (a dead module
     * blocks the real init thread for good, e.g. bc28's "AT" poll after reboot), which no input should
     * decide. So once MAX_SILENT commands of one input have gone unanswered, the modem is taken to be back
     * and answers every further unanswered command with a bare OK. */
    if (++g_silent > MAX_SILENT)
    {
        if (resp->buf_size > 3)
        {
            memcpy(resp->buf, "OK", 3);
            resp->buf_len = 3;
            resp->line_counts = 1;
        }
        return RT_EOK;
    }
    return -RT_ETIMEOUT;
}

/* The handshake with a live module: the modem is taken to be up and answering. */
int at_client_obj_wait_connect(at_client_t client, rt_uint32_t timeout)
{
    (void)client; (void)timeout;
    return RT_EOK;
}

static struct rt_device g_serial;
static struct at_client g_client;
/* The chip's own device struct (struct at_device_<chip>, what at_device_register() is given): the
 * generic struct at_device is embedded in it and user_data points back at it, as in the BSP. */
#define CHIP_STRUCT CAT(at_device_, CHIP)
static struct CHIP_STRUCT g_chip;
static struct CHIP_STRUCT g_chip_init;
#define g_device (g_chip.device)
static struct at_device_class g_class;
static struct netdev g_netdev;
static struct at_socket g_socket;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    strcpy(g_serial.parent.name, "uart2");
    g_client.device = &g_serial;
    g_client.recv_bufsz = RECV_LINE_BUFSZ;
    g_client.recv_line_buf = calloc(1, RECV_LINE_BUFSZ);

    CHIP_CLASS_REGISTER(&g_class);
    at_device_class_register(&g_class, 1);
    strcpy(g_device.name, "dev0");
    g_device.class = &g_class;
    g_device.client = &g_client;
    g_device.netdev = &g_netdev;
    strcpy(g_netdev.name, "dev0"); /* the class registers the netdev under the device's name */
    g_device.is_init = RT_TRUE;
    g_device.sockets = calloc(g_class.socket_num ? g_class.socket_num : 1, sizeof(struct at_socket));
    g_chip.device_name = "dev0";
    g_chip.client_name = "uart2";
#ifdef HAVE_RECV_LINE_NUM
    g_chip.recv_line_num = RECV_LINE_BUFSZ;
#endif
#ifdef HAVE_WIFI
    g_chip.wifi_ssid = "mayhem-ap";
    g_chip.wifi_password = "secret123";
#endif
    g_device.user_data = &g_chip;
    rt_slist_append(&at_device_list, &g_device.list);
    g_chip_init = g_chip;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char ip[16] = {0};
    struct netdev_ping_resp ping;

    g_chip = g_chip_init; /* per-input state: the chip struct (incl. the device list node) is restored */
    memset(&ping, 0, sizeof(ping));
    g_all = data; g_all_len = size; g_all_pos = 0;
    rtt_shim_reset();
    g_silent = 0;

    /* power-up / SIM / signal / registration sequence, then the netdev info queries */
    modem_next_chunk();
    CHIP_INIT_THREAD(&g_device); /* what <chip>_net_init() runs, as a thread or inline */
    modem_next_chunk();
    rtt_shim_run_work(); /* the system workqueue: classes queue their netdev-info query there */
#ifdef HAVE_SET_INFO
    CHIP_SET_INFO(&g_netdev);
#endif
#ifdef HAVE_PING
    modem_next_chunk();
    CHIP_PING(&g_netdev, "example.com", 32, 1000, &ping
#if RT_VER_NUM >= 0x50100
              , RT_FALSE
#endif
              );
#endif

    /* socket ops: connect / send / close / DNS resolve all read their answers from the stream */
    memset(&g_socket, 0, sizeof(g_socket));
    g_socket.device = &g_device;
    g_socket.socket = 0;
    g_socket.type = AT_SOCKET_TCP;
    if (g_class.socket_ops)
    {
        char host[] = "1.2.3.4";
        if (g_class.socket_ops->at_connect) { modem_next_chunk(); g_class.socket_ops->at_connect(&g_socket, host, 80, AT_SOCKET_TCP, RT_TRUE); }
        if (g_class.socket_ops->at_send) { modem_next_chunk(); g_class.socket_ops->at_send(&g_socket, "hello", 5, AT_SOCKET_TCP); }
        if (g_class.socket_ops->at_domain_resolve) { modem_next_chunk(); g_class.socket_ops->at_domain_resolve("example.com", ip); }
        if (g_class.socket_ops->at_closesocket) { modem_next_chunk(); g_class.socket_ops->at_closesocket(&g_socket); }
    }
#ifdef RESP_SELFTEST
    /* what the parsers produced, for mayhem/test.sh */
    {
        char a[32], d0[32], d1[32], pa[32];
        netdev_ip4addr_ntoa_r(&g_netdev.ip_addr, a, sizeof(a));
        netdev_ip4addr_ntoa_r(&g_netdev.dns_servers[0], d0, sizeof(d0));
        netdev_ip4addr_ntoa_r(&g_netdev.dns_servers[1], d1, sizeof(d1));
        netdev_ip4addr_ntoa_r(&ping.ip_addr, pa, sizeof(pa));
        printf("ip=%s dns=%s,%s ping=%s len=%u ticks=%u ttl=%u resolved=%s\n", a, d0, d1, pa,
               (unsigned)ping.data_len, (unsigned)ping.ticks, (unsigned)ping.ttl, ip);
    }
#endif
    return 0;
}

#if defined(URC_SELFTEST) || defined(RESP_SELFTEST)
int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    static uint8_t buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    LLVMFuzzerInitialize(NULL, NULL);
    LLVMFuzzerTestOneInput(buf, n);
    return 0;
}
#endif
