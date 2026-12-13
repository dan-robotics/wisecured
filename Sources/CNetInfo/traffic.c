// In-process read of the network interfaces' byte counters: sysctl(NET_RT_IFLIST2), the same
// 64-bit counters `netstat -ib` prints. Read-only; sends nothing on the network.

#include "CNetInfo.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/route.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

int wn_link_bytes(unsigned long long *bytes_in, unsigned long long *bytes_out) {
    *bytes_in = 0;
    *bytes_out = 0;
    int mib[6] = { CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0 };
    size_t len = 0;
    if (sysctl(mib, 6, NULL, &len, NULL, 0) < 0) return -errno;
    len += 4096;                                   // room for interfaces that appear meanwhile
    char *buf = malloc(len);
    if (!buf) return -ENOMEM;
    if (sysctl(mib, 6, buf, &len, NULL, 0) < 0) { int e = errno; free(buf); return -e; }

    int counted = 0;
    for (char *p = buf; p + sizeof(struct if_msghdr) <= buf + len; ) {
        struct if_msghdr *m = (struct if_msghdr *)p;
        if (m->ifm_msglen == 0) break;
        if (m->ifm_type == RTM_IFINFO2) {
            struct if_msghdr2 *m2 = (struct if_msghdr2 *)p;
            char name[IF_NAMESIZE] = { 0 };
            int up = (m2->ifm_flags & IFF_UP) && (m2->ifm_flags & IFF_RUNNING) && !(m2->ifm_flags & IFF_LOOPBACK);
            // Physical links only ("en": Wi-Fi, Ethernet, USB/iPhone tethering). VPN tunnels
            // (utun, ipsec) carry the same traffic again, so counting them would double it.
            if (up && if_indextoname(m2->ifm_index, name) && strncmp(name, "en", 2) == 0) {
                *bytes_in += m2->ifm_data.ifi_ibytes;
                *bytes_out += m2->ifm_data.ifi_obytes;
                counted++;
            }
        }
        p += m->ifm_msglen;
    }
    free(buf);
    return counted;
}
