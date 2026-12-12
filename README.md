# FuckKeylogger

FuckKeylogger monitors selected HTTP, HTTPS, and WebSocket traffic in GTA: San Andreas / SA-MP. It runs as an ASI on Windows with MoonLoader, or as an AML plugin on Android with MonetLoader. It reports URLs found in outgoing requests and can block those requests or unload the Lua script that sent them. A URL in a script's source code alone does not trigger an alert.

A URL is not proof of malicious activity. Check the script and destination before deciding whether to trust them. FuckKeylogger is not a firewall: it does not inspect game packets or change responses.

## Install

### Android (AML + MonetLoader)

1. Copy the `libFuckKeylogger.so` build for your device's ABI into the game's AML mods folder.
2. Copy `FuckKeylogger.lua` into the top-level `monetloader` folder.
3. Start the game and wait for SA-MP to load. If mimgui is installed, enter `/fkl` to open settings.

### Windows (ASI Loader + SA-MP / MoonLoader)

1. Install an ASI Loader, such as Silent's ASI Loader or Ultimate ASI Loader, in the GTA San Andreas folder.
2. Copy the 32-bit `FuckKeylogger.asi` into the game folder, `scripts/`, or `plugins/`.
3. For the Lua settings window and automatic script unloading, install MoonLoader (`MoonLoader.asi` and `lua51.dll`) and copy `FuckKeylogger.lua` into `moonloader/`. Open settings with `/fkl` if SAMPFUNCS is installed, or press F10 if mimgui is installed without SAMPFUNCS.

The `FuckKeylogger-all` build contains Android libraries for `armeabi-v7a` and `arm64-v8a`, the Windows ASI, the companion Lua script, and `include/FuckKeyloggerAPI.h`. Alerts appear in SA-MP chat. On Android, blocked requests also show an AML toast.

## What it monitors

The Lua hooks watch scripts as they load, then add network-monitoring wrappers to their Lua states. The wrappers cover LuaSocket, LuaSec, requests, Copas, lua-http constructors and `:go()`, `ws.connect`, `luaws.connect`, `luajit-request.send`, and Lua-CURL options.

When available, native hooks add another layer of coverage:

- **Android:** `send`, `sendto`, `SSL_write`, and `SSL_write_ex`.
- **Windows:** Winsock2 (`send`, `sendto`, `WSASend`, `WSASendTo`, `closesocket`); WinINet (`InternetOpenUrlA/W`, `InternetConnectA/W`, `HttpOpenRequestA/W`, `HttpSendRequestA/W`, `HttpSendRequestExA/W`); WinHTTP (`WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`); URLMon (`URLDownloadToFileA/W`, `URLDownloadToCacheFileA/W`, `URLOpenStreamA/W`, `URLOpenBlockingStreamA/W`); Schannel (`InitializeSecurityContextA/W`, `EncryptMessage`); and OpenSSL (`SSL_write`, `SSL_write_ex`). Windows hooks use a stack backtrace to identify the calling module, such as an `.asi`, `.sf`, or `.dll` file.

Trusted domains do not trigger alerts, blocking, or automatic unloading. Trusted scripts are left out of the Lua wrappers. You can turn blocking and automatic unloading on or off. When unloading is enabled, the plugin queues the request for the companion Lua script to handle on MonetLoader's main thread using `script.list()` and `:unload()`. It retries for up to 15 seconds while a script loads. A filename or relative path must match one loaded script. After a successful unload, the same script will not be unloaded again for 30 seconds.

## Settings

Settings are saved in `FuckKeylogger.json`; regular logs go to `FuckKeylogger.log`. When the plugin finds a MonetLoader or MoonLoader folder, it uses that folder's `security` and `logs` subfolders. Otherwise, it uses the AML config path or app storage.

```json
{
  "enabled": true,
  "auto_unload": true,
  "block_urls": true,
  "monitor_native_network": true,
  "trusted_scripts": [],
  "trusted_domains": ["wearedevs.net", "luaobfuscator.com"]
}
```

| Setting | Default | Description |
| --- | --- | --- |
| `enabled` | `true` | Turn monitoring on or off. |
| `auto_unload` | `true` | Unload the Lua script associated with an untrusted outgoing request, when its source can be identified. |
| `block_urls` | `true` | Block requests to untrusted URLs. |
| `monitor_native_network` | `true` | Try to hook native socket and TLS functions. |
| `trusted_scripts` | `[]` | Script filenames, paths, SHA-256 hashes, or `sha256:<hash>` entries to trust. |
| `trusted_domains` | `wearedevs.net`, `luaobfuscator.com` | Domains to trust, including their subdomains. |

Domains are normalized before use. For example, `*.example.com` trusts `example.com` and its subdomains. Set `trusted_domains` to an empty list to trust none. Older settings named `automatically_unload_detected_scripts`, `block_detected_urls`, and `hook_native_net` are still accepted; the plugin saves the current names.

## Request logs and privacy

When a monitored request contains a URL, the plugin saves the details it could capture to `FuckKeylogger-requests.log` and `FuckKeylogger-requests.jsonl`, including requests it blocked. The `.log` file is formatted for reading; the JSONL file preserves the captured bytes using `\\xHH` escapes for backslashes, control bytes, and non-ASCII bytes. The readable log omits most control bytes and can make request data look like separate log fields, so it is not byte-for-byte evidence.

These files are **not redacted**. They may contain passwords, authorization tokens, cookies, or personal information. Keep them private and delete them when you no longer need them. New files use mode `0600` where supported, but the plugin does not change permissions on existing files. Logs are not rotated or deleted automatically, and repeated hooks may save the same request more than once.

Lua captures inspect visible `headers`, `body`, `data`, and `source` fields, plus LuaSocket's `request(url, body)` form. They may differ from what the client eventually sends: a client can add headers or encode data later, and a streamed body cannot be read without consuming it. Native HTTP/1 captures include headers and any body fragment already in the buffer. Later writes are not captured, and the native buffer is limited to 16 KiB. Responses are not captured.

Lua strings and table entry counts do not have a configured size limit. Cyclic tables, tables nested more than 64 levels, and tables that cannot be safely inspected are marked as unsupported and set `truncated` to `true`. The plugin marks other unsupported values and streaming functions without executing them.

## Coverage and limitations

- Detection comes from URLs observed in monitored outgoing requests. A URL written in Lua source is not a finding. The plugin does not decode bytecode or recover encrypted or obfuscated strings.
- LuaSocket and LuaSec request tables with a `host` are checked as well as URL strings. Direct HTTP/1 writes are assembled up to 16 KiB of headers. Data sent before the headers are complete cannot be taken back, and partial writes may evade inspection.
- The lua-http wrappers check constructor arguments and the request host at `:go()`, including redirects that use the wrapped method. They do not cover every lower-level lua-http API or changes made during a request. The extra Lua-cURL and WebSocket wrappers also do not cover every API; FFI calls are not inspected. A blocked constructor returns `nil` and an error message.
- Lua wrappers need a guarded state. They may miss functions cached before installation, replaced later, or used in independent worker states such as effil. Native hooks may still see some of that traffic.
- Native TLS inspection needs an exported symbol that can be hooked. Traffic may be sent before a newly loaded library is found. The TLS hooks do not cover HTTP/2, HTTP/3, mbedTLS, or hidden and statically linked TLS implementations. Other network paths and URLs assembled at runtime may also be missed.
- Native hooks cannot always identify the Lua script that started a request, so automatic unloading may not be possible. When a blocked `SSL_write_ex` call returns `0`, the plugin sets `errno` to `EACCES`; it does not create the TLS library's `SSL_get_error` state.

## C API

The combined build includes `FuckKeyloggerAPI.h`. `FuckKeylogger_GetAPI()` returns API version 4. Check `struct_size` and `api_version` before using it. The interface includes settings, counters, config reload, buffer inspection, and accessors for the last detected URL and pending unload requests.

`inspect_lua_buffer` remains for compatibility. It returns `0` for valid input, leaves `reason_out` empty, and returns `-1` on error. URLs in script source are no longer flagged. `get_flagged_scripts_count` also remains for compatibility and always returns `0`. The unload and URL accessors return `1` when a value is available, `0` when there is none, and `-1` if the output buffer is too small or the call fails. If the unload path buffer is too small, the request stays queued. The native dispatcher handles automatic unloading.

## Build

### Windows `.asi` (32-bit x86)

You need CMake 3.21 or newer, Ninja, and either MinGW-w64 (`i686-w64-mingw32-g++-posix`) or MSVC (Win32 / x86).

```bash
cmake -S . -B build-win32 -G Ninja \\
  -DCMAKE_SYSTEM_NAME=Windows \\
  -DCMAKE_SYSTEM_PROCESSOR=x86 \\
  -DCMAKE_C_COMPILER=i686-w64-mingw32-gcc-posix \\
  -DCMAKE_CXX_COMPILER=i686-w64-mingw32-g++-posix \\
  -DCMAKE_RC_COMPILER=i686-w64-mingw32-windres \\
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-win32 --target FuckKeylogger --parallel 2
```

This creates `build-win32/FuckKeylogger.asi` with the C/C++ runtime linked in, so no MinGW or LuaJIT DLLs are needed.

### Android `.so`

You need CMake 3.21 or newer, Ninja, Android NDK r30, Android API 21, and the static C++ runtime.

```bash
cmake -S . -B build-arm64 -G Ninja \\
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \\
  -DANDROID_ABI=arm64-v8a \\
  -DANDROID_PLATFORM=android-21 \\
  -DANDROID_STL=c++_static \\
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-arm64 --target FuckKeylogger --parallel 2
```

For a 32-bit device, set `-DANDROID_ABI=armeabi-v7a`. Release builds enable stack protection, fortified libc calls, RELRO, a non-executable stack, hidden symbols, and section garbage collection. The ARM64 build is aligned for 16 KiB pages. Hook trampolines are made executable only after they are populated.

The shared library does not depend on LuaJIT, MonetLoader, or an external crypto library at runtime. Keep the AML interface declaration's virtual method order in sync with the loader ABI.
