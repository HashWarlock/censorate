/* One independent userspace Ethernet host. The only link is the caller's
 * callback. No host interfaces or OS network sockets are opened. */
#include "lwip/tcpip.h"
#include "lwip/etharp.h"
#include "lwip/sockets.h"
#include <semaphore.h>
#include <string.h>

static struct netif nic;
static unsigned char station;
static sem_t started;
static void (*transmit)(const void *, int);

static err_t output(struct netif *n, struct pbuf *p) {
    unsigned char frame[1600];
    if (p->tot_len > sizeof(frame)) return ERR_BUF;
    pbuf_copy_partial(p, frame, p->tot_len, 0);
    transmit(frame, p->tot_len);
    return ERR_OK;
}

static err_t configure(struct netif *n) {
    n->name[0] = 'l'; n->name[1] = 'b';
    n->hwaddr_len = 6;
    n->hwaddr[0] = 2;
    n->hwaddr[5] = station ? station : ip4_addr4(netif_ip4_addr(n));
    n->mtu = 1500;
    n->output = etharp_output;
    n->linkoutput = output;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    return ERR_OK;
}
static void ready(void *arg) { sem_post(&started); }

void start_host(int last, void (*tx)(const void *, int)) {
    ip4_addr_t ip, mask, gw;
    IP4_ADDR(&ip, 192, 0, 2, last);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gw, 0, 0, 0, 0);
    transmit = tx;
    sem_init(&started, 0, 0);
    tcpip_init(ready, NULL);
    sem_wait(&started);
    LOCK_TCPIP_CORE();
    netif_add(&nic, &ip, &mask, &gw, NULL, configure, tcpip_input);
    netif_set_default(&nic);
    netif_set_up(&nic);
    netif_set_link_up(&nic);
    UNLOCK_TCPIP_CORE();
}
/* Fixed attachment across address changes in the isolated admission test. */
void start_station(int last, unsigned char link_id, void (*tx)(const void *, int)) {
    station = link_id;
    start_host(last, tx);
}
int nonblocking(int fd) { return lwip_fcntl(fd, F_SETFL, O_NONBLOCK); }
int deliver(const void *data, int len) {
    struct pbuf *p = pbuf_alloc(PBUF_RAW, len, PBUF_RAM);
    if (!p) return -1;
    pbuf_take(p, data, len);
    if (tcpip_input(p, &nic) == ERR_OK) return 0;
    pbuf_free(p);
    return -1;
}
int open_fd(int udp) {
    int fd = lwip_socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    struct timeval timeout = { 4, 0 };
    lwip_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    lwip_setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    return fd;
}
int address_fd(int fd, int port, int server) {
    struct sockaddr_in dest = {0};
    dest.sin_len = sizeof dest;
    dest.sin_family = AF_INET;
    dest.sin_port = lwip_htons(port);
    dest.sin_addr.s_addr = lwip_htonl(0xc0000214);
    if (server) return lwip_bind(fd, (struct sockaddr *)&dest, sizeof dest);
    return lwip_connect(fd, (struct sockaddr *)&dest, sizeof dest);
}
/* Read the ephemeral port from the virtual client's socket. The packet
 * decoder and the supervisor cannot supply this observation. */
int local_port(int fd) {
    struct sockaddr_in local = {0};
    socklen_t n = sizeof local;
    if (lwip_getsockname(fd, (struct sockaddr *)&local, &n)) return -1;
    return lwip_ntohs(local.sin_port);
}
static struct sockaddr_in peer;
int receive_data(int fd, void *buf, int len) {
    socklen_t size = sizeof peer;
    return lwip_recvfrom(fd, buf, len, 0, (struct sockaddr *)&peer, &size);
}
int reply_dns(int fd, const void *buf, int len) {
    return lwip_sendto(fd, buf, len, 0, (struct sockaddr *)&peer, sizeof peer);
}
/* Tear down the interrupted virtual stream without retrying its payload
 * when a later policy change reopens the old path. */
int abort_on_close(int fd) {
    const struct linger now = {1, 0};
    return lwip_setsockopt(fd, SOL_SOCKET, SO_LINGER, &now, sizeof now);
}
/* Typed ABI for the C++ service fixture. Keep lwIP-specific declarations
 * inside this library, including its own socket address and length types. */
int accept_fd(int fd) { return lwip_accept(fd, NULL, NULL); }
int send_data(int fd, const char *data, int len) { return (int)lwip_send(fd, data, len, 0); }
int read_data(int fd, char *data, int len) { return (int)lwip_recv(fd, data, len, 0); }
