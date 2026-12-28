# Windows ASan wrapper for `cargo fuzz`

On Windows MSVC, `cargo fuzz` builds with `-Zsanitizer=address` and links
the VS `clang_rt.asan_static_runtime_thunk-x86_64.lib`. Its `.WEAK` thunks call
`__sanitizer_register_weak_function` with **unsuffixed** names
(`__sanitizer_weak_hook_memcmp`, `__sanitizer_on_print`, …), but the VS
`clang_rt.asan_dynamic-x86_64.dll` exports only the `__dll`-suffixed forms.
The DLL's `InternalGetProcAddress` does an exact match, so the lookup fails:

```
==73964==ERROR: Failed to find sanitizer DLL export '__sanitizer_weak_hook_memcmp'
AddressSanitizer: CHECK failed: sanitizer_win_interception.cpp:39
```

## Fix

`clang_rt.asan_dynamic-x86_64.dll` here is a wrapper built from
`vs_wrapper.def` + `wrapper_main.c`:

- forwards all 653 exports of the VS 14.51 DLL to `clang_rt_real.dll`
  (a copy of the original VS DLL),
- adds 11 unsuffixed weak-hook aliases forwarding to the `__dll` forms,
- defines `__sanitizer_register_weak_function` itself, looking the name up
  in the wrapper (which exports both forms).

## Rebuild

```sh
# from the repo root, with vcvars64 loaded:
clang -shared -nostdlib -o fuzz/windows-asan/clang_rt.asan_dynamic-x86_64.dll \
    -Wl,/DEF:fuzz/windows-asan/vs_wrapper.def \
    -Wl,/ENTRY:DllMain fuzz/windows-asan/wrapper_main.c \
    -L. -lclang_rt_real -lkernel32
```

Then copy `clang_rt.asan_dynamic-x86_64.dll` and `clang_rt_real.dll` beside
each fuzz binary (`fuzz/target/x86_64-pc-windows-msvc/release/*.exe`) and run
`cargo +nightly fuzz run <target> -- -max_total_time=60 -max_len=1048576`.

`vs_exports.txt` is the export list the `.def` file was generated from.
