/* Harmless probe: an HTTP request to 127.0.0.1:45677 where nothing listens, with its own HTTP listener on 127.0.0.1:45678.
   Built with -DUSE_WINHTTP it uses WinHTTP, otherwise WinINet. Exit code 10: the request failed. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#ifdef USE_WINHTTP
#include <winhttp.h>
#else
#include <wininet.h>
#endif
#include <stdio.h>
#include <string.h>

#define SOURCE_PORT 45677
#define TARGET_PORT 45678

static SOCKET listener;

static DWORD WINAPI serve(LPVOID unused)
{
    char buf[2048];
    const char *answer = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    SOCKET peer = accept(listener, NULL, NULL);
    (void)unused;
    if (peer == INVALID_SOCKET) return 1;
    recv(peer, buf, sizeof(buf), 0);
    send(peer, answer, (int)strlen(answer), 0);
    shutdown(peer, SD_SEND);
    Sleep(200);
    closesocket(peer);
    return 0;
}

int main(void)
{
    WSADATA data; struct sockaddr_in a; HANDLE thread; int ok = 0;
    WSAStartup(MAKEWORD(2, 2), &data);
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_port = htons(TARGET_PORT); a.sin_addr.S_un.S_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(listener, 1) != 0) { printf("listener failed\n"); return 5; }
    thread = CreateThread(NULL, 0, serve, NULL, 0, NULL);
#ifdef USE_WINHTTP
    {
        HINTERNET s = WinHttpOpen(L"InetProbe", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        HINTERNET c = s ? WinHttpConnect(s, L"127.0.0.1", SOURCE_PORT, 0) : NULL;
        HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", L"/", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
        WinHttpSetTimeouts(r, 3000, 3000, 3000, 3000);
        ok = r && WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
    }
#else
    {
        HINTERNET s = InternetOpenW(L"InetProbe", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        HINTERNET c = s ? InternetConnectW(s, L"127.0.0.1", SOURCE_PORT, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
        HINTERNET r = c ? HttpOpenRequestW(c, L"GET", L"/", NULL, NULL, NULL, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0) : NULL;
        DWORD t = 3000;
        if (r) { InternetSetOptionW(r, INTERNET_OPTION_CONNECT_TIMEOUT, &t, sizeof(t)); InternetSetOptionW(r, INTERNET_OPTION_RECEIVE_TIMEOUT, &t, sizeof(t)); }
        ok = r && HttpSendRequestW(r, NULL, 0, NULL, 0);
    }
#endif
    if (!ok) { printf("request to source port %d failed, error=%lu\n", SOURCE_PORT, GetLastError()); return 10; }
    WaitForSingleObject(thread, 3000);
    printf("request reached the listener on port %d\nOK\n", TARGET_PORT);
    return 0;
}
