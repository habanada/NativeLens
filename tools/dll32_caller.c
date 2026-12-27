// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
#include <windows.h>
#include <stdio.h>
#include <io.h>
#include <fcntl.h>
typedef int (__cdecl *fi)(void);
typedef const char* (__cdecl *fv)(void);
typedef char* (__cdecl *fa)(const char*, const char*);
typedef void (__cdecl *ff)(void*);
int main(int argc, char** argv){
  /* h.exe <dll> <file> [options] ; writes version line to stderr and the JSON to stdout */
  HMODULE m = LoadLibraryA(argv[1]);
  if(!m){ fprintf(stderr,"LOAD FAILED %lu\n", GetLastError()); return 3; }
  fi iv=(fi)GetProcAddress(m,"nl_interface_version"); fv ver=(fv)GetProcAddress(m,"nl_version");
  fa an=(fa)GetProcAddress(m,"nl_analyze_file"); ff fr=(ff)GetProcAddress(m,"nl_free");
  if(!iv||!ver||!an||!fr){ fprintf(stderr,"EXPORTS MISSING\n"); return 4; }
  fprintf(stderr,"interface %d version %s pointer %d bit\n", iv(), ver(), (int)(sizeof(void*)*8));
  _setmode(_fileno(stdout), _O_BINARY);
  char* r = an(argv[2], argc>3?argv[3]:NULL);
  if(!r){ fprintf(stderr,"NULL result\n"); return 5; }
  fputs(r, stdout); fr(r);
  return 0;
}
