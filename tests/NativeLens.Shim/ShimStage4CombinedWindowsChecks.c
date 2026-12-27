#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")

typedef DWORD (WINAPI *abi_version)(void);
typedef HANDLE (WINAPI *create_file_w)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef DWORD (WINAPI *get_attributes_w)(LPCWSTR);
typedef BOOL (WINAPI *delete_file_w)(LPCWSTR);
typedef LONG (WINAPI *reg_create_w)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
typedef LONG (WINAPI *reg_open_w)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *reg_set_w)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_query_w)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG (WINAPI *reg_close)(HKEY);
typedef int (WSAAPI *shim_connect)(SOCKET, const struct sockaddr *, int);

static HMODULE shim;
static create_file_w shim_create;
static get_attributes_w shim_attrs;
static delete_file_w shim_delete;
static reg_create_w shim_regcreate;
static reg_open_w shim_regopen;
static reg_set_w shim_regset;
static reg_query_w shim_regquery;
static reg_close shim_regclose;
static shim_connect shim_socketconnect;
static wchar_t file_name[MAX_PATH], reg_name[256];
static LONG failures;

static void check(int ok, const char *label)
{
    if (ok) printf("PASS %s\n", label);
    else { InterlockedIncrement(&failures); printf("FAIL %s win=%lu wsa=%d\n", label, GetLastError(), WSAGetLastError()); }
}

static int escape_json(const char *src, char *out, size_t max)
{
    size_t i = 0;
    while (*src) {
        char c = *src++;
        if (c == '\\' || c == '"') {
            if (i + 2 >= max) return 0;
            out[i++] = '\\'; out[i++] = c;
        } else {
            if (i + 1 >= max || (unsigned char)c < 32) return 0;
            out[i++] = c;
        }
    }
    if (i >= max) return 0;
    out[i] = 0;
    return 1;
}

static int write_file(const char *path, const char *value)
{
    HANDLE h; DWORD n;
    h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!WriteFile(h, value, (DWORD)strlen(value), &n, NULL)) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return n == strlen(value);
}

static DWORD WINAPI stress_worker(LPVOID param)
{
    int i; HKEY h; DWORD v, type, len;
    (void)param;
    for (i = 0; i < 100; ++i) {
        if (shim_attrs(file_name) == INVALID_FILE_ATTRIBUTES) InterlockedIncrement(&failures);
        if (shim_regopen(HKEY_LOCAL_MACHINE, reg_name, 0, KEY_READ, &h) != ERROR_SUCCESS) InterlockedIncrement(&failures);
        else {
            v = 0; len = sizeof(v);
            if (shim_regquery(h,L"Count",NULL,&type,(LPBYTE)&v,&len) != ERROR_SUCCESS || v != 777) InterlockedIncrement(&failures);
            if (shim_regclose(h) != ERROR_SUCCESS) InterlockedIncrement(&failures);
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    char temp[MAX_PATH], local[MAX_PATH], work[MAX_PATH], original[MAX_PATH], original_file[MAX_PATH];
    char shim_path[MAX_PATH], rules_path[MAX_PATH], target[MAX_PATH];
    char src_json[MAX_PATH * 2], target_json[MAX_PATH * 2], registry_json[512];
    char buffer[8192], check_buffer[24];
    DWORD n, out_len, disp, type, value;
    HANDLE h, threads[6]; HKEY key;
    abi_version get_abi;
    WSADATA wsa; SOCKET listener, client, accepted;
    struct sockaddr_in addr; int len;
    DWORD target_port, source_port;
    int i, status, connected;
    if (argc != 2) { fprintf(stderr,"Usage: ShimStage4CombinedWindowsChecks NativeLensShim.dll\n"); return 2; }
    if (WSAStartup(MAKEWORD(2,2),&wsa) != 0) return 3;
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) return 4;
    memset(&addr,0,sizeof(addr)); addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); addr.sin_port = 0;
    if (bind(listener,(struct sockaddr *)&addr,sizeof(addr)) != 0 || listen(listener,8) != 0) return 5;
    len = sizeof(addr);
    if (getsockname(listener,(struct sockaddr *)&addr,&len) != 0) return 6;
    target_port = ntohs(addr.sin_port);
    source_port = (target_port == 65535) ? 65534 : (target_port + 1);
    if (!GetTempPathA(MAX_PATH,temp) || !GetEnvironmentVariableA("LOCALAPPDATA",local,MAX_PATH)) return 7;
    if (snprintf(work,sizeof(work),"%sNLShimStage4-%lu",temp,GetCurrentProcessId()) <= 0) return 8;
    if (snprintf(original,sizeof(original),"%s\\Original",work) <= 0) return 9;
    if (snprintf(original_file,sizeof(original_file),"%s\\config.txt",original) <= 0) return 10;
    if (snprintf(shim_path,sizeof(shim_path),"%s\\NativeLensShim.dll",work) <= 0) return 11;
    if (snprintf(rules_path,sizeof(rules_path),"%s\\NativeLensShim.json",work) <= 0) return 12;
    if (snprintf(target,sizeof(target),"%s\\NativeLens\\Shims\\Stage4-%lu\\Files",local,GetCurrentProcessId()) <= 0) return 13;
    if (!CreateDirectoryA(work,NULL) || !CreateDirectoryA(original,NULL)) return 14;
    if (!CopyFileA(argv[1],shim_path,TRUE) || !write_file(original_file,"original")) return 15;
    if (!escape_json(original,src_json,sizeof(src_json)) || !escape_json(target,target_json,sizeof(target_json))) return 16;
    if (snprintf(registry_json,sizeof(registry_json),"HKCU\\\\Software\\\\NativeLens\\\\Shims\\\\Stage4-%lu",GetCurrentProcessId()) <= 0) return 17;
    n = (DWORD)snprintf(buffer,sizeof(buffer),
      "{\"schema\":\"nativelens.shim/2\",\"diagnostics\":{\"logPaths\":false},\"rules\":["
      "{\"id\":\"file\",\"enabled\":true,\"group\":\"file\",\"source\":\"%s\",\"target\":\"%s\",\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"},"
      "{\"id\":\"registry\",\"enabled\":true,\"group\":\"registry\",\"source\":\"HKLM\\\\Software\\\\NLShimStage4%lu\",\"target\":\"%s\",\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"},"
      "{\"id\":\"tcp\",\"enabled\":true,\"group\":\"network\",\"protocol\":\"winsock\",\"sourceHost\":\"127.0.0.1\",\"sourcePort\":%lu,\"targetHost\":\"127.0.0.1\",\"targetPort\":%lu,\"mode\":\"redirect\",\"priority\":100,\"fallback\":\"deny\"}]}",
      src_json,target_json,GetCurrentProcessId(),registry_json,source_port,target_port);
    if (n >= sizeof(buffer) || !write_file(rules_path,buffer)) return 18;
    if (MultiByteToWideChar(CP_ACP,0,original_file,-1,file_name,MAX_PATH) <= 0) return 19;
    swprintf(reg_name,sizeof(reg_name)/sizeof(reg_name[0]),L"Software\\NLShimStage4%lu",GetCurrentProcessId());
    shim = LoadLibraryA(shim_path);
    if (!shim) { check(0,"load native shim DLL"); return 20; }
    get_abi = (abi_version)GetProcAddress(shim,"NativeLensShimAbiV4");
    shim_create = (create_file_w)GetProcAddress(shim,"CreateFileW");
    shim_attrs = (get_attributes_w)GetProcAddress(shim,"GetFileAttributesW");
    shim_delete = (delete_file_w)GetProcAddress(shim,"DeleteFileW");
    shim_regcreate = (reg_create_w)GetProcAddress(shim,"RegCreateKeyExW");
    shim_regopen = (reg_open_w)GetProcAddress(shim,"RegOpenKeyExW");
    shim_regset = (reg_set_w)GetProcAddress(shim,"RegSetValueExW");
    shim_regquery = (reg_query_w)GetProcAddress(shim,"RegQueryValueExW");
    shim_regclose = (reg_close)GetProcAddress(shim,"RegCloseKey");
    shim_socketconnect = (shim_connect)GetProcAddress(shim,"connect");
    if (!get_abi || !shim_create || !shim_attrs || !shim_delete || !shim_regcreate ||
      !shim_regopen || !shim_regset || !shim_regquery || !shim_regclose || !shim_socketconnect) return 21;
    check(get_abi() == 0x00040001,"runtime ABI export");
    h = shim_create(file_name,GENERIC_WRITE,FILE_SHARE_READ,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    check(h != INVALID_HANDLE_VALUE,"redirected file open");
    if (h != INVALID_HANDLE_VALUE) {
        check(WriteFile(h,"virtual",7,&out_len,NULL) && out_len == 7,"write virtual file");
        CloseHandle(h);
    }
    h = CreateFileA(original_file,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    check(h != INVALID_HANDLE_VALUE,"original still exists");
    if (h != INVALID_HANDLE_VALUE) {
        memset(check_buffer,0,sizeof(check_buffer));
        check(ReadFile(h,check_buffer,8,&out_len,NULL) && out_len == 8 && !memcmp(check_buffer,"original",8),"original preserved");
        CloseHandle(h);
    }
    check(shim_attrs(file_name) != INVALID_FILE_ATTRIBUTES,"virtual file attributes");
    status = shim_regcreate(HKEY_LOCAL_MACHINE,reg_name,0,NULL,REG_OPTION_NON_VOLATILE,KEY_ALL_ACCESS,NULL,&key,&disp);
    check(status == ERROR_SUCCESS,"virtual registry create");
    if (status == ERROR_SUCCESS) {
        value = 777;
        check(shim_regset(key,L"Count",0,REG_DWORD,(const BYTE *)&value,sizeof(value)) == ERROR_SUCCESS,"virtual registry write");
        out_len = sizeof(value); value = 0;
        check(shim_regquery(key,L"Count",NULL,&type,(LPBYTE)&value,&out_len) == ERROR_SUCCESS &&
          value == 777 && type == REG_DWORD,"virtual registry read");
        check(shim_regclose(key) == ERROR_SUCCESS,"registry handle close");
    }
    for (i = 0; i < 6; ++i) threads[i] = CreateThread(NULL,0,stress_worker,NULL,0,NULL);
    for (i = 0; i < 6; ++i) check(threads[i] != NULL,"stress thread created");
    for (i = 0; i < 6; ++i) if (threads[i]) {
        check(WaitForSingleObject(threads[i],30000) == WAIT_OBJECT_0,"stress worker completed");
        CloseHandle(threads[i]);
    }
    check(failures == 0,"600 concurrent file and registry calls");
    client = socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    addr.sin_port = htons((u_short)source_port);
    connected = client != INVALID_SOCKET && shim_socketconnect(client,(struct sockaddr *)&addr,sizeof(addr)) == 0;
    check(connected,"TCP source port redirected to local listener");
    if (connected) {
        accepted = accept(listener,NULL,NULL);
        check(accepted != INVALID_SOCKET,"local TCP listener accepted");
        if (accepted != INVALID_SOCKET) closesocket(accepted);
    }
    if (client != INVALID_SOCKET) closesocket(client);
    check(shim_delete(file_name),"virtual delete");
    check(shim_attrs(file_name) == INVALID_FILE_ATTRIBUTES,"virtual tombstone hides original");
    check(GetFileAttributesA(original_file) != INVALID_FILE_ATTRIBUTES,"original remains after virtual delete");
    FreeLibrary(shim);
    closesocket(listener);
    WSACleanup();
    DeleteFileA(original_file); DeleteFileA(rules_path); DeleteFileA(shim_path);
    RemoveDirectoryA(original); RemoveDirectoryA(work);
    printf("RESULT stage4 combined+stress: %ld failures\n",failures);
    return failures ? 1 : 0;
}
