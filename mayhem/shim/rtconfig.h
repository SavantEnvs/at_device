/* Minimal RT-Thread configuration for building the at_device classes and the RT-Thread AT client
 * on a Linux host under the fuzzers. Kernel services are provided by mayhem/rtt_shim.c. */
#ifndef RT_CONFIG_H__
#define RT_CONFIG_H__

#define RT_VER_NUM 0x50100 /* class code selects its RT-Thread >= 5.1 API (ping is_bind, 3-arg at_client_init) */
#define RT_NAME_MAX 16
#define RT_ALIGN_SIZE 8
#define RT_THREAD_PRIORITY_32
#define RT_THREAD_PRIORITY_MAX 32
#define RT_TICK_PER_SECOND 1000
#define RT_USING_COMPONENTS_INIT
#define RT_USING_DEVICE
#define RT_USING_MUTEX
#define RT_USING_SEMAPHORE
#define RT_USING_EVENT
#define RT_USING_HEAP
#define RT_USING_SMALL_MEM
#define RT_USING_LIBC
#define RT_USING_NETDEV
#define RT_USING_SAL
#define RT_USING_POSIX_FS
#define SAL_USING_POSIX
#define NETDEV_USING_PING
#define NETDEV_IPV4 1
#define NETDEV_IPV6 0
#define AT_USING_CLIENT
#define AT_USING_SOCKET
#define AT_SW_VERSION_NUM 0x10400
#define AT_CMD_MAX_LEN 128
#define AT_CLIENT_NUM_MAX 1
#define RT_USING_NEWLIBC
#define RT_USING_PIN
#define RT_USING_SERIAL
#define RT_USING_SYSTEM_WORKQUEUE

/* Values the classes take from their Kconfig options (at_device_<chip>.c sample/reset code). */
#define N21_SAMPLE_POWER_PIN -1
#define N58_SAMPLE_POWER_PIN -1
#define AT_DEVICE_BC28_OP_BAND 8
#define BC28_SAMPLE_BAUD_RATE 9600

#endif
