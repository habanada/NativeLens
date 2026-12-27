typedef unsigned long DWORD;
typedef void *HANDLE;
__declspec(dllimport) DWORD __stdcall GetFileAttributesW(const unsigned short *path);
__declspec(dllimport) HANDLE __stdcall CreateFileW(const unsigned short *path, DWORD access, DWORD share, void *security, DWORD disposition, DWORD flags, HANDLE templ);
#ifdef SHIM_TEST_MIXED
__declspec(dllimport) DWORD __stdcall GetLastError(void);
#endif
volatile DWORD ShimStage2Observed;
void __cdecl NativeLensFixtureEntry(void)
{
  const unsigned short path[] = {'C', ':', '\\', 'N', 'a', 't', 'i', 'v', 'e', 'L', 'e', 'n', 's', 'S', 'h', 'i', 'm', 'F', 'i', 'x', 't', 'u', 'r', 'e', '.', 'i', 'n', 'i', 0};
  ShimStage2Observed = GetFileAttributesW(path);
  (void)CreateFileW(path, 0x80000000ul, 1ul, 0, 3ul, 0ul, 0);
#ifdef SHIM_TEST_MIXED
  ShimStage2Observed = GetLastError();
#endif
}
