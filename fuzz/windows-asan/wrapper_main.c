#include <windows.h>
#include <string.h>

/* The exe's static thunk passes UNSUFFIXED weak-hook names (e.g.
   __sanitizer_weak_hook_memcmp) to __sanitizer_register_weak_function,
   but the VS clang_rt DLL exports only the __dll-suffixed forms.
   This wrapper defines __sanitizer_register_weak_function itself and
   looks the name up in the wrapper (which exports both forms), so the
   lookup succeeds. */
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) { return TRUE; }

__declspec(dllexport) BOOL __cdecl __sanitizer_register_weak_function(
    const char *export_name, unsigned long long user_function,
    unsigned long long *old_user_function) {
  HMODULE self = GetModuleHandleA("clang_rt.asan_dynamic-x86_64.dll");
  if (!self) return FALSE;
  void *addr = GetProcAddress(self, export_name);
  if (!addr) return FALSE;
  if (old_user_function) *old_user_function = (unsigned long long)addr;
  return TRUE;
}
