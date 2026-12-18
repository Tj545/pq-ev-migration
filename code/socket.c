#include "socket.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#ifndef _WIN32
#include <netdb.h>
#include <netinet/tcp.h>
#include <sys/time.h>
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

int socket_init(void)
{
#ifdef _WIN32
    WSADATA wsa;

    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0)
    {
        printf("WSAStartup failed.\n");
        return -1;
    }
#else
    /* v1 (B15): a peer that disconnects mid-write must not kill us. */
    signal(SIGPIPE, SIG_IGN);
#endif

    return 0;
}

void socket_cleanup(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

socket_t start_server(int port)
{
    socket_t server_socket;
    struct sockaddr_in server_addr;
    int one = 1;

    server_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    if (server_socket == INVALID_SOCKET)
    {
        printf("Socket creation failed.\n");
        return INVALID_SOCKET;
    }

    /* v1: allow quick restarts while old connections sit in TIME_WAIT. */
    setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));

    memset(&server_addr, 0, sizeof(server_addr));

    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons((unsigned short)port);

    if (bind(server_socket,
             (struct sockaddr *)&server_addr,
             sizeof(server_addr))
        == SOCKET_ERROR)
    {
        printf("Bind failed.\n");

        closesocket(server_socket);

        return INVALID_SOCKET;
    }

    if (listen(server_socket, 64) == SOCKET_ERROR)
    {
        printf("Listen failed.\n");

        closesocket(server_socket);

        return INVALID_SOCKET;
    }

    printf("Listening on port %d...\n", port);

    return server_socket;
}

socket_t accept_client(socket_t server_socket)
{
    struct sockaddr_in client_addr;

#ifdef _WIN32
    int len = sizeof(client_addr);
#else
    socklen_t len = sizeof(client_addr);
#endif

    socket_t client_socket =
        accept(server_socket,
               (struct sockaddr *)&client_addr,
               &len);

    if (client_socket == INVALID_SOCKET)
    {
        printf("Accept failed.\n");
    }
    else
    {
        int one = 1;
        setsockopt(client_socket, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    }

    return client_socket;
}

socket_t connect_server(const char *host, int port)
{
    struct addrinfo hints, *res = NULL, *ai;
    char portstr[16];
    socket_t sock = INVALID_SOCKET;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portstr, sizeof(portstr), "%d", port);

    if (getaddrinfo(host, portstr, &hints, &res) != 0)
    {
        printf("Connection failed: cannot resolve %s.\n", host);
        return INVALID_SOCKET;
    }

    for (ai = res; ai != NULL; ai = ai->ai_next)
    {
        sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock == INVALID_SOCKET)
            continue;
        if (connect(sock, ai->ai_addr, (int)ai->ai_addrlen) != SOCKET_ERROR)
            break;
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);

    if (sock == INVALID_SOCKET)
    {
        printf("Connection failed.\n");
        return INVALID_SOCKET;
    }

    {
        int one = 1;
        setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    }
    return sock;
}

int sock_set_timeouts(socket_t sock, int seconds)
{
#ifdef _WIN32
    DWORD ms = (DWORD)seconds * 1000;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms)) != 0) return -1;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof(ms)) != 0) return -1;
#else
    struct timeval tv;
    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return -1;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return -1;
#endif
    return 0;
}

int sock_send_all(socket_t sock, const void *buf, size_t len)
{
    const char *p = (const char *)buf;

    while (len > 0)
    {
        int chunk = len > 65536 ? 65536 : (int)len;
        int n = (int)send(sock, p, chunk, MSG_NOSIGNAL);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int sock_recv_all(socket_t sock, void *buf, size_t len)
{
    char *p = (char *)buf;

    while (len > 0)
    {
        int chunk = len > 65536 ? 65536 : (int)len;
        int n = (int)recv(sock, p, chunk, 0);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;      /* error, timeout (EAGAIN) or orderly close */
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int send_frame(socket_t sock,
               uint32_t type,
               const void *payload,
               uint32_t length)
{
    MessageHeader header;

    header.type = type;
    header.length = length;

    if (sock_send_all(sock, &header, sizeof(header)) != 0)
        return -1;

    if (length > 0 && sock_send_all(sock, payload, length) != 0)
        return -1;

    return 0;
}

int receive_frame(socket_t sock,
                  MessageHeader *header,
                  void *payload)
{
    if (sock_recv_all(sock, header, sizeof(MessageHeader)) != 0)
        return -1;

    if (header->length > MAX_PAYLOAD_SIZE)
        return -1;

    if (header->length > 0 && sock_recv_all(sock, payload, header->length) != 0)
        return -1;

    return 0;
}

void close_socket(socket_t sock)
{
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}
