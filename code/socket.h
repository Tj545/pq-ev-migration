#ifndef SOCKET_H
#define SOCKET_H

#include <stddef.h>
#include "protocol.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>

#pragma comment(lib,"Ws2_32.lib")

typedef SOCKET socket_t;

#else

/* v0-linux port: POSIX equivalents of the Winsock names used in socket.c. */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

typedef int socket_t;

#define INVALID_SOCKET (-1)
#define SOCKET_ERROR   (-1)
#define closesocket(s) close(s)

#endif

int socket_init(void);
void socket_cleanup(void);

socket_t start_server(int port);
socket_t accept_client(socket_t server);

/* v1: host may be a name or an IPv4/IPv6 literal (getaddrinfo). */
socket_t connect_server(const char *host, int port);

/* v1: loop until all bytes are sent / received (fixes B4: frames split
 * across TCP segments). Return 0 on success, -1 on error, timeout or EOF.
 * Sends never raise SIGPIPE (fixes B15). */
int sock_send_all(socket_t sock, const void *buf, size_t len);
int sock_recv_all(socket_t sock, void *buf, size_t len);

/* v1: per-socket send/receive timeout in seconds (fixes B5 together with
 * the forking server). */
int sock_set_timeouts(socket_t sock, int seconds);

/* Legacy v0 framing, kept for the original demo programs. Now loops. */
int send_frame(socket_t sock,
               uint32_t type,
               const void *payload,
               uint32_t length);

int receive_frame(socket_t sock,
                  MessageHeader *header,
                  void *payload);

void close_socket(socket_t sock);

#endif
