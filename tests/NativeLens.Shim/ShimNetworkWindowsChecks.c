#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <wininet.h>
#include <stdio.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "wininet.lib")

typedef int (WSAAPI *shim_getaddrinfo_a)(PCSTR, PCSTR, const ADDRINFOA *, PADDRINFOA *);
typedef int (WSAAPI *shim_getaddrinfo_w)(PCWSTR, PCWSTR, const ADDRINFOW *, PADDRINFOW *);
typedef struct hostent *(WSAAPI *shim_gethostbyname)(const char *);
typedef int (WSAAPI *shim_connect)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *shim_wsaconnect)(SOCKET, const struct sockaddr *, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef HINTERNET (WINAPI *shim_winhttpconnect)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
typedef HINTERNET (WINAPI *shim_internetconnectw)(HINTERNET, LPCWSTR, INTERNET_PORT, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI *shim_internetconnecta)(HINTERNET, LPCSTR, INTERNET_PORT, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);

static SOCKET listener_socket = INVALID_SOCKET;
static SOCKET listener_ipv6 = INVALID_SOCKET;
static unsigned short target_ipv6_port, source_ipv6_port;
static unsigned short target_port, source_port;
static HMODULE shim_module;
static shim_getaddrinfo_a getaddrinfo_a_shim;
static shim_getaddrinfo_w getaddrinfo_w_shim;
static shim_gethostbyname gethostbyname_shim;
static shim_connect connect_shim;
static shim_wsaconnect wsaconnect_shim;
static shim_winhttpconnect winhttpconnect_shim;
static shim_internetconnectw internetconnectw_shim;
static shim_internetconnecta internetconnecta_shim;
static char work_dir[MAX_PATH], work_dll[MAX_PATH], work_json[MAX_PATH];
static int passed, failed;

static void check(int ok, const char *test)
{
    if (ok) { passed++; printf("PASS %s\n", test); }
    else { failed++; printf("FAIL %s WSA=%d WIN=%lu\n", test, WSAGetLastError(), GetLastError()); }
}

static int create_listener(void)
{
    struct sockaddr_in addr;
    int len = sizeof(addr);
    listener_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener_socket == INVALID_SOCKET) return 0;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(listener_socket, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) return 0;
    if (listen(listener_socket, 8) == SOCKET_ERROR) return 0;
    if (getsockname(listener_socket, (struct sockaddr *)&addr, &len) == SOCKET_ERROR) return 0;
    target_port = ntohs(addr.sin_port);
    source_port = target_port == 65535 ? 65534 : (unsigned short)(target_port + 1);
    return source_port != target_port;
}

static int create_ipv6_listener(void)
{
    struct sockaddr_in6 addr;
    int len = sizeof(addr);
    listener_ipv6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (listener_ipv6 == INVALID_SOCKET) return 0;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    if (InetPtonW(AF_INET6, L"::1", &addr.sin6_addr) != 1) return 0;
    addr.sin6_port = 0;
    if (bind(listener_ipv6, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) return 0;
    if (listen(listener_ipv6, 8) == SOCKET_ERROR) return 0;
    if (getsockname(listener_ipv6, (struct sockaddr *)&addr, &len) == SOCKET_ERROR) return 0;
    target_ipv6_port = ntohs(addr.sin6_port);
    source_ipv6_port = target_ipv6_port == 65535 ? 65534 : (unsigned short)(target_ipv6_port + 1);
    return source_ipv6_port != target_ipv6_port;
}

static int make_rules(const char *source_dll)
{
    char temp[MAX_PATH], config[4096];
    HANDLE h;
    DWORD written;
    if (!GetTempPathA(sizeof(temp), temp)) return 0;
    if (snprintf(work_dir, sizeof(work_dir), "%sNativeLensShimStage3-%lu", temp, GetCurrentProcessId()) <= 0) return 0;
    if (!CreateDirectoryA(work_dir, NULL)) return 0;
    if (snprintf(work_dll, sizeof(work_dll), "%s\\NativeLensShim.dll", work_dir) <= 0) return 0;
    if (snprintf(work_json, sizeof(work_json), "%s\\NativeLensShim.json", work_dir) <= 0) return 0;
    if (!CopyFileA(source_dll, work_dll, TRUE)) return 0;
    snprintf(config, sizeof(config),
      "{\"schema\":\"nativelens.shim/2\",\"diagnostics\":{\"logPaths\":false},\"rules\":["
      "{\"id\":\"local-socket\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winsock\",\"sourceHost\":\"127.0.0.1\",\"sourcePort\":%u,\"targetHost\":\"127.0.0.1\",\"targetPort\":%u,\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"},"
      "{\"id\":\"local-dns\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winsock\",\"sourceHost\":\"localhost\",\"sourcePort\":%u,\"targetHost\":\"127.0.0.1\",\"targetPort\":%u,\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"},"
      "{\"id\":\"legacy-hostname\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winsock\",\"sourceHost\":\"nativelens-test.invalid\",\"sourcePort\":0,\"targetHost\":\"localhost\",\"targetPort\":0,\"mode\":\"redirect\",\"priority\":110,\"fallback\":\"deny\"},"
      "{\"id\":\"observe-numeric\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winsock\",\"sourceHost\":\"127.0.0.2\",\"sourcePort\":%u,\"targetHost\":\"127.0.0.1\",\"targetPort\":%u,\"mode\":\"observe\",\"priority\":120,\"fallback\":\"deny\"},"
      "{\"id\":\"ipv6-loopback\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winsock\",\"sourceHost\":\"::1\",\"sourcePort\":%u,\"targetHost\":\"::1\",\"targetPort\":%u,\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"},"
      "{\"id\":\"ipv6-dns\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winsock\",\"sourceHost\":\"ipv6-test.invalid\",\"sourcePort\":0,\"targetHost\":\"::1\",\"targetPort\":0,\"mode\":\"redirect\",\"priority\":110,\"fallback\":\"deny\"},"
      "{\"id\":\"winhttp-port\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winhttp\",\"sourceHost\":\"localhost\",\"sourcePort\":%u,\"targetHost\":\"localhost\",\"targetPort\":%u,\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"},"
      "{\"id\":\"wininet-port\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"wininet\",\"sourceHost\":\"localhost\",\"sourcePort\":%u,\"targetHost\":\"localhost\",\"targetPort\":%u,\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"}]}",
      source_port, target_port, source_port, target_port, source_port, target_port,
      source_ipv6_port, target_ipv6_port, source_port, target_port, source_port, target_port);
    h = CreateFileA(work_json, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, config, (DWORD)strlen(config), &written, NULL) || written != strlen(config)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static int load_exports(void)
{
    shim_module = LoadLibraryA(work_dll);
    if (!shim_module) return 0;
    getaddrinfo_a_shim = (shim_getaddrinfo_a)GetProcAddress(shim_module, "getaddrinfo");
    getaddrinfo_w_shim = (shim_getaddrinfo_w)GetProcAddress(shim_module, "GetAddrInfoW");
    gethostbyname_shim = (shim_gethostbyname)GetProcAddress(shim_module, "gethostbyname");
    connect_shim = (shim_connect)GetProcAddress(shim_module, "connect");
    wsaconnect_shim = (shim_wsaconnect)GetProcAddress(shim_module, "WSAConnect");
    winhttpconnect_shim = (shim_winhttpconnect)GetProcAddress(shim_module, "WinHttpConnect");
    internetconnectw_shim = (shim_internetconnectw)GetProcAddress(shim_module, "InternetConnectW");
    internetconnecta_shim = (shim_internetconnecta)GetProcAddress(shim_module, "InternetConnectA");
    return getaddrinfo_a_shim && getaddrinfo_w_shim && gethostbyname_shim && connect_shim &&
      wsaconnect_shim && winhttpconnect_shim && internetconnectw_shim && internetconnecta_shim;
}

static void test_dns(void)
{
    char service[16];
    wchar_t wservice[16];
    PADDRINFOA a = NULL;
    PADDRINFOW w = NULL;
    struct sockaddr_in *address;
    struct hostent *host;
    snprintf(service, sizeof(service), "%u", source_port);
    swprintf(wservice, sizeof(wservice) / sizeof(wservice[0]), L"%u", source_port);
    check(getaddrinfo_a_shim("localhost", service, NULL, &a) == 0 && a != NULL, "getaddrinfo redirected");
    if (a) {
        address = (struct sockaddr_in *)a->ai_addr;
        check(a->ai_family == AF_INET && ntohs(address->sin_port) == target_port &&
          ntohl(address->sin_addr.s_addr) == INADDR_LOOPBACK, "getaddrinfo new host and port");
        freeaddrinfo(a);
    }
    check(getaddrinfo_w_shim(L"localhost", wservice, NULL, &w) == 0 && w != NULL, "GetAddrInfoW redirected");
    if (w) {
        address = (struct sockaddr_in *)w->ai_addr;
        check(w->ai_family == AF_INET && ntohs(address->sin_port) == target_port, "GetAddrInfoW new port");
        FreeAddrInfoW(w);
    }
    a = NULL;
    check(getaddrinfo_a_shim("ipv6-test.invalid", "80", NULL, &a) == 0 && a != NULL,
      "IPv6 target resolved through getaddrinfo");
    if (a) {
        check(a->ai_family == AF_INET6, "IPv6 address family preserved");
        freeaddrinfo(a);
    }
    {
        ADDRINFOA hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_flags = AI_NUMERICHOST;
        a = NULL;
        check(getaddrinfo_a_shim("missing.invalid", "80", &hints, &a) != 0,
          "failed DNS/name lookup returned an error without external DNS");
        if (a) freeaddrinfo(a);
    }
    host = gethostbyname_shim("nativelens-test.invalid");
    check(host != NULL && host->h_addrtype == AF_INET, "gethostbyname hostname-only redirect");
    a = NULL;
    check(getaddrinfo_a_shim("127.0.0.2", service, NULL, &a) == 0 && a != NULL, "observe original success");
    if (a) {
        address = (struct sockaddr_in *)a->ai_addr;
        check(ntohs(address->sin_port) == source_port &&
          ntohl(address->sin_addr.s_addr) == 0x7f000002, "observe has not modified target");
        freeaddrinfo(a);
    }
}

static void test_socket(int use_wsa)
{
    SOCKET s, peer;
    struct sockaddr_in dest;
    int ok;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { check(0, "socket creation"); return; }
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dest.sin_port = htons(source_port);
    ok = use_wsa ? wsaconnect_shim(s, (struct sockaddr *)&dest, sizeof(dest), NULL, NULL, NULL, NULL)
                 : connect_shim(s, (struct sockaddr *)&dest, sizeof(dest));
    check(ok == 0, use_wsa ? "WSAConnect redirected" : "connect redirected");
    if (ok == 0) {
        peer = accept(listener_socket, NULL, NULL);
        check(peer != INVALID_SOCKET, "local listener accepted shim connection");
        if (peer != INVALID_SOCKET) closesocket(peer);
    }
    closesocket(s);
}

static void test_ipv6_socket(void)
{
    SOCKET s, peer;
    struct sockaddr_in6 dest;
    int ok;
    if (listener_ipv6 == INVALID_SOCKET || target_ipv6_port == 0) {
        printf("SKIP IPv6 bind unavailable on this Windows host\n");
        return;
    }
    s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { check(0, "IPv6 socket creation"); return; }
    memset(&dest, 0, sizeof(dest));
    dest.sin6_family = AF_INET6;
    InetPtonW(AF_INET6, L"::1", &dest.sin6_addr);
    dest.sin6_port = htons(source_ipv6_port);
    ok = connect_shim(s, (struct sockaddr *)&dest, sizeof(dest));
    check(ok == 0, "IPv6 exact socket-address/port redirect");
    if (ok == 0) {
        peer = accept(listener_ipv6, NULL, NULL);
        check(peer != INVALID_SOCKET, "IPv6 redirected loopback accepted");
        if (peer != INVALID_SOCKET) closesocket(peer);
    }
    closesocket(s);
}

static void test_nonblocking_socket(void)
{
    SOCKET s, peer;
    struct sockaddr_in dest;
    unsigned long mode = 1;
    fd_set fd;
    struct timeval timeout;
    int ok, error, size = sizeof(error);
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { check(0, "nonblocking socket creation"); return; }
    ioctlsocket(s, FIONBIO, &mode);
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dest.sin_port = htons(source_port);
    ok = connect_shim(s, (struct sockaddr *)&dest, sizeof(dest));
    check(ok == 0 || (ok == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK),
      "nonblocking connect returns standard WinSock status");
    FD_ZERO(&fd);
    FD_SET(s, &fd);
    timeout.tv_sec = 2;
    timeout.tv_usec = 0;
    ok = select(0, NULL, &fd, NULL, &timeout);
    error = -1;
    if (ok > 0) getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&error, &size);
    check(ok > 0 && error == 0, "nonblocking mapped connection completed");
    if (ok > 0 && error == 0) {
        peer = accept(listener_socket, NULL, NULL);
        check(peer != INVALID_SOCKET, "nonblocking local listener accepted connection");
        if (peer != INVALID_SOCKET) closesocket(peer);
    }
    closesocket(s);
}

typedef struct { char service[16]; int failures; } DNSStress;

static DWORD WINAPI dns_stress_thread(LPVOID ctx)
{
    DNSStress *arg = (DNSStress *)ctx;
    int i;
    for (i = 0; i < 80; i++) {
        PADDRINFOA answer = NULL;
        int ok = getaddrinfo_a_shim("localhost", arg->service, NULL, &answer);
        if (ok != 0 || answer == NULL) arg->failures++;
        else {
            struct sockaddr_in *address = (struct sockaddr_in *)answer->ai_addr;
            if (answer->ai_family != AF_INET || ntohs(address->sin_port) != target_port) arg->failures++;
        }
        if (answer) freeaddrinfo(answer);
    }
    return 0;
}

static void test_parallel_dns(void)
{
    HANDLE threads[8];
    DNSStress tasks[8];
    unsigned i;
    for (i = 0; i < 8; i++) {
        memset(&tasks[i], 0, sizeof(tasks[i]));
        snprintf(tasks[i].service, sizeof(tasks[i].service), "%u", source_port);
        threads[i] = CreateThread(NULL, 0, dns_stress_thread, &tasks[i], 0, NULL);
    }
    for (i = 0; i < 8; i++) {
        if (threads[i]) {
            WaitForSingleObject(threads[i], INFINITE);
            CloseHandle(threads[i]);
        } else tasks[i].failures++;
        check(tasks[i].failures == 0, "concurrent DNS redirect thread");
    }
}

static DWORD WINAPI http_listener(LPVOID unused)
{
    SOCKET peer;
    fd_set readers;
    struct timeval deadline;
    DWORD read_timeout = 4000;
    char data[4096];
    const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
    (void)unused;
    FD_ZERO(&readers);
    FD_SET(listener_socket, &readers);
    deadline.tv_sec = 5;
    deadline.tv_usec = 0;
    if (select(0, &readers, NULL, NULL, &deadline) <= 0) return 1;
    peer = accept(listener_socket, NULL, NULL);
    if (peer == INVALID_SOCKET) return 1;
    setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, (const char *)&read_timeout, sizeof(read_timeout));
    if (recv(peer, data, sizeof(data), 0) <= 0) { closesocket(peer); return 1; }
    send(peer, response, (int)strlen(response), 0);
    shutdown(peer, SD_BOTH);
    closesocket(peer);
    return 0;
}

static void test_winhttp(void)
{
    HINTERNET session, connection, request;
    HANDLE server_thread;
    DWORD result;
    session = WinHttpOpen(L"NativeLensStage3", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    check(session != NULL, "WinHttpOpen own session");
    if (!session) return;
    connection = winhttpconnect_shim(session, L"localhost", source_port, 0);
    check(connection != NULL, "WinHttpConnect shim port rule");
    if (connection) {
        request = WinHttpOpenRequest(connection, L"GET", L"/", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
        check(request != NULL, "WinHttpOpenRequest");
        if (request) {
            server_thread = CreateThread(NULL, 0, http_listener, NULL, 0, NULL);
            check(server_thread != NULL, "WinHTTP local server thread");
            if (server_thread) {
                check(WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
                      && WinHttpReceiveResponse(request, NULL), "WinHTTP request reached redirected local port");
                result = WaitForSingleObject(server_thread, 5000);
                check(result == WAIT_OBJECT_0, "WinHTTP local server completed");
                CloseHandle(server_thread);
            }
            WinHttpCloseHandle(request);
        }
        request = WinHttpOpenRequest(connection, L"GET", L"/", NULL, WINHTTP_NO_REFERER,
          WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        check(request != NULL, "WinHTTP TLS request constructed");
        if (request) {
            server_thread = CreateThread(NULL, 0, http_listener, NULL, 0, NULL);
            if (server_thread) {
                int sent = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
                if (sent) sent = WinHttpReceiveResponse(request, NULL);
                check(!sent, "TLS on plaintext server rejected without HTTPS downgrade");
                result = WaitForSingleObject(server_thread, 5000);
                check(result == WAIT_OBJECT_0, "TLS test local server completed");
                CloseHandle(server_thread);
            } else check(0, "TLS test local server thread");
            WinHttpCloseHandle(request);
        }
        WinHttpCloseHandle(connection);
    }
    WinHttpCloseHandle(session);
}

static void test_wininet(void)
{
    HINTERNET session, connection, request;
    HANDLE server_thread;
    DWORD result;
    session = InternetOpenW(L"NativeLensStage3", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    check(session != NULL, "InternetOpen own session");
    if (!session) return;
    connection = internetconnectw_shim(session, L"localhost", source_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    check(connection != NULL, "InternetConnectW shim port rule");
    if (connection) {
        request = HttpOpenRequestW(connection, L"GET", L"/", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
        check(request != NULL, "HttpOpenRequestW");
        if (request) {
            server_thread = CreateThread(NULL, 0, http_listener, NULL, 0, NULL);
            check(server_thread != NULL, "WinINet local server thread");
            if (server_thread) {
                check(HttpSendRequestW(request, NULL, 0, NULL, 0), "WinINet request reached redirected local port");
                result = WaitForSingleObject(server_thread, 5000);
                check(result == WAIT_OBJECT_0, "WinINet local server completed");
                CloseHandle(server_thread);
            }
            InternetCloseHandle(request);
        }
        InternetCloseHandle(connection);
    }
    connection = internetconnecta_shim(session, "localhost", source_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    check(connection != NULL, "InternetConnectA shim port rule");
    if (connection) InternetCloseHandle(connection);
    InternetCloseHandle(session);
}

int main(int argc, char **argv)
{
    WSADATA data;
    int initialized = 0;
    if (argc != 2) { fprintf(stderr, "Usage: ShimNetworkWindowsChecks.exe path_to_own_NativeLensShim.dll\n"); return 2; }
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return 2;
    initialized = 1;
    if (!create_listener()) {
        fprintf(stderr, "TCP listener setup failed\n");
        failed++;
    } else {
        if (!create_ipv6_listener()) {
            if (listener_ipv6 != INVALID_SOCKET) closesocket(listener_ipv6);
            listener_ipv6 = INVALID_SOCKET;
            source_ipv6_port = 44001;
            target_ipv6_port = 44002;
        }
    }
    if (failed || !make_rules(argv[1]) || !load_exports()) {
        fprintf(stderr, "Setup failed: WSA=%d WIN=%lu\n", WSAGetLastError(), GetLastError());
        failed++;
    } else {
        test_dns();
        test_socket(0);
        test_socket(1);
        test_ipv6_socket();
        test_nonblocking_socket();
        test_parallel_dns();
        test_winhttp();
        test_wininet();
    }
    if (shim_module) FreeLibrary(shim_module);
    if (listener_socket != INVALID_SOCKET) closesocket(listener_socket);
    if (listener_ipv6 != INVALID_SOCKET) closesocket(listener_ipv6);
    if (initialized) WSACleanup();
    if (*work_json) DeleteFileA(work_json);
    if (*work_dll) DeleteFileA(work_dll);
    if (*work_dir) RemoveDirectoryA(work_dir);
    printf("RESULT passed=%d failed=%d\n", passed, failed);
    return failed ? 1 : 0;
}
