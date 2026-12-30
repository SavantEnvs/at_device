#ifndef RTT_SHIM_H
#define RTT_SHIM_H
#include <stddef.h>
#include <stdint.h>
/* Set the byte stream the fake serial device serves to rt_device_read(). */
void rtt_shim_set_input(const uint8_t *data, size_t size);
/* Reset the shim state kept across a run (pin read counter). */
void rtt_shim_reset(void);
/* Run the work item a class queued with rt_work_submit(), as the system workqueue would. */
void rtt_shim_run_work(void);
#endif
