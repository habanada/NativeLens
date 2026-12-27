library NativeLensShimFile;

uses NativeLens.Shim.FileAdapter, NativeLens.Shim.DeleteAdapter, NativeLens.Shim.FindAdapter,
  NativeLens.Shim.MoveAdapter, NativeLens.Shim.RegistryAdapter;

exports
  ShimCreateFileW name 'CreateFileW',
  ShimCreateFileA name 'CreateFileA',
  ShimGetFileAttributesW name 'GetFileAttributesW',
  ShimGetFileAttributesA name 'GetFileAttributesA',
  ShimGetFileAttributesExW name 'GetFileAttributesExW',
  ShimGetFileAttributesExA name 'GetFileAttributesExA',
  ShimCreateDirectoryW name 'CreateDirectoryW',
  ShimCreateDirectoryA name 'CreateDirectoryA',
  ShimDeleteFileW name 'DeleteFileW',
  ShimDeleteFileA name 'DeleteFileA',
  ShimFindFirstFileW name 'FindFirstFileW',
  ShimFindFirstFileA name 'FindFirstFileA',
  ShimFindNextFileW name 'FindNextFileW',
  ShimFindNextFileA name 'FindNextFileA',
  ShimFindClose name 'FindClose',
  ShimMoveFileExW name 'MoveFileExW',
  ShimMoveFileExA name 'MoveFileExA',
  ShimRegOpenKeyExW name 'RegOpenKeyExW',
  ShimRegOpenKeyExA name 'RegOpenKeyExA',
  ShimRegCreateKeyExW name 'RegCreateKeyExW',
  ShimRegCreateKeyExA name 'RegCreateKeyExA',
  ShimRegQueryValueExW name 'RegQueryValueExW',
  ShimRegQueryValueExA name 'RegQueryValueExA',
  ShimRegSetValueExW name 'RegSetValueExW',
  ShimRegSetValueExA name 'RegSetValueExA',
  ShimRegEnumKeyExW name 'RegEnumKeyExW',
  ShimRegEnumKeyExA name 'RegEnumKeyExA',
  ShimRegEnumValueW name 'RegEnumValueW',
  ShimRegEnumValueA name 'RegEnumValueA',
  ShimRegDeleteValueW name 'RegDeleteValueW',
  ShimRegDeleteValueA name 'RegDeleteValueA',
  ShimRegDeleteKeyW name 'RegDeleteKeyW',
  ShimRegDeleteKeyA name 'RegDeleteKeyA',
  ShimRegQueryInfoKeyW name 'RegQueryInfoKeyW',
  ShimRegQueryInfoKeyA name 'RegQueryInfoKeyA',
  ShimRegCloseKey name 'RegCloseKey';

begin
  // The host starts threads that call into this library; the memory manager of this library must lock for them
  IsMultiThread := True;
end.
