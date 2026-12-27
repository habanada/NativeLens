/* Harmless probe: connects to 127.0.0.1:45677 where nothing listens, after opening its own listener on 127.0.0.1:45678.
   Uses ordinary static ws2_32 imports like any WinSock program. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define SOURCE_PORT 45677
#define TARGET_PORT 45678

static struct sockaddr_in addr(unsigned short port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.S_un.S_addr = htonl(INADDR_LOOPBACK);
    return a;
}

int main(void)
{
    WSADATA data; SOCKET listener, client, peer; struct sockaddr_in a; int rc;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return 4;
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    a = addr(TARGET_PORT);
    if (listener == INVALID_SOCKET || bind(listener, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(listener, 1) != 0) { printf("listener failed %d\n", WSAGetLastError()); return 5; }
    client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    a = addr(SOURCE_PORT);
    rc = connect(client, (struct sockaddr *)&a, sizeof(a));
    if (rc != 0) { printf("connect to source port %d failed, error=%d\n", SOURCE_PORT, WSAGetLastError()); return 10; }
    printf("connect to source port %d succeeded\n", SOURCE_PORT);
    peer = accept(listener, NULL, NULL);
    if (peer == INVALID_SOCKET) { printf("accept failed, error=%d\n", WSAGetLastError()); return 11; }
    printf("listener on port %d accepted the connection\nOK\n", TARGET_PORT);
    closesocket(peer); closesocket(client); closesocket(listener);
    WSACleanup();
    return 0;
}
