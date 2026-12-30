# Known findings left out of the fuzz targets

## ml307 and m6315: `<chip>_netdev_ping()` passes NULL to `sscanf()`

`class/ml307/at_device_ml307.c:566` and `class/m6315/at_device_m6315.c:433` do

    rt_sscanf(at_resp_get_line_by_kw(resp, "+MPING:"), "+MPING:%d,%*s", &response);

`at_resp_get_line_by_kw()` returns NULL when the modem's answer has no such line (an `ERROR`, a timeout, a
different URC first), and NULL goes straight into `sscanf()`. Any ping answer without the keyword crashes,
so a response-parser target that includes ping cannot get past its first input (the empty input crashes).

`mayhem/build.sh` builds `fuzz_resp_ml307` and `fuzz_resp_m6315` without the ping call (`HAVE_PING` unset
for these two chips) so the rest of their parsers (init, netdev info, connect/send/resolve) are fuzzed.
To reproduce: build `mayhem/fuzz_resp.c` for the chip with `-DHAVE_PING` and run it on the empty input
`ping-no-keyword` here (a silent modem during the ping step).
