# FuckKeylogger

FuckKeylogger is a security plugin for Android AML (MonetLoader) and Windows GTA: San Andreas / SA-MP (`FuckKeylogger.asi` via ASI Loader + MoonLoader). It scans scripts and monitors selected network calls for HTTP, HTTPS, and WebSocket URLs. Depending on the configuration, it can block detected requests and unload the Lua script associated with a detection.

A URL alone does not establish malicious intent. Review alerts and trust legitimate scripts or domains as needed. FuckKeylogger is not a firewall and does not inspect game packets or modify responses.

## Installation

### Android (AML + MonetLoader)

1. Copy the `libFuckKeylogger.so` build for your device's ABI to the game's AML mods folder.
2. Copy `FuckKeylogger.lua` to the top-level `monetloader` scripts folder.
3. Start the game and wait for SA-MP to load. Use `/fkl` to open settings if mimgui is available.

### Windows PC (ASI Loader + SA-MP / MoonLoader)

1. Install an ASI Loader (such as Silent's ASI Loader or Ultimate ASI Loader) in your GTA San Andreas directory.
2. Copy `FuckKeylogger.asi` (32-bit x86) to your GTA San Andreas root folder (or `scripts/` / `plugins/`).
3. Optional (for Lua settings UI and automatic script unloading): install MoonLoader (`MoonLoader.asi` + `lua51.dll`) and copy `FuckKeylogger.lua` into `moonloader/`. Use `/fkl` (with SAMPFUNCS) or `F10` (when SAMPFUNCS is absent and `mimgui` is installed) to open settings.

The `FuckKeylogger-all` CI artifact contains libraries for `armeabi-v7a` and `arm64-v8a`, `win32/FuckKeylogger.asi`, the companion Lua script, and `include/FuckKeyloggerAPI.h`. Alerts appear in SA-MP chat; blocked requests on Android also produce an AML toast.

## How it works

- At startup, scans `.lua` and `.luac` files in MonetLoader and MoonLoader script folders, excluding `lib`.
- Inspects Lua chunks through LuaJIT or Lua loader hooks (`lua51.dll` / `MoonLoader.asi` on Windows, `libmonetloader.so` / `libluajit.so` on Android).
- Wraps HTTP and socket modules including LuaSocket, LuaSec, requests and Copas. It also checks lua-http constructors and request `:go()`, `ws.connect`, `luaws.connect`, `luajit-request.send`, and Lua-cURL `easy` options.
- When available, hooks native network and TLS APIs:
  - **Android**: `send`, `sendto`, `SSL_write`, `SSL_write_ex`.
  - **Windows**: Winsock2 (`send`, `sendto`, `WSASend`, `WSASendTo`, `closesocket`), WinINet (`InternetOpenUrlA/W`, `InternetConnectA/W`, `HttpOpenRequestA/W`, `HttpSendRequestA/W`, `HttpSendRequestExA/W`), WinHTTP (`WinHttpConnect`, `WinHttpOpenRequest`, `WinHttpSendRequest`), URLMon (`URLDownloadToFileA/W`, `URLDownloadToCacheFileA/W`, `URLOpenStreamA/W`, `URLOpenBlockingStreamA/W`), Schannel (`InitializeSecurityContextA/W`, `EncryptMessage`), and OpenSSL (`SSL_write`, `SSL_write_ex`). Native calls resolve the calling module (`.asi`, `.sf`, `.dll`) via stack backtrace.
- Excludes trusted domains and supports a trusted-script list. Blocking and automatic unloading are configurable.

The native mod queues unload requests and processes them on MonetLoader's main thread through the trusted companion Lua state. It uses MonetLoader's `script.list()` and `:unload()` bindings; the watcher thread does not call Lua or destroy scripts. Matching retries for up to 15 seconds while a script loads. A filename or relative path must identify one loaded script; failures are reported in chat. Successful unloads suppress duplicates for 30 seconds.

## Configuration

Settings are saved atomically to `FuckKeylogger.json`; logs are written to `FuckKeylogger.log`. When a MonetLoader or MoonLoader folder is found, the mod uses its `security` and `logs` subfolders. Otherwise, it uses the AML config path or app storage.

```json
{
  "enabled": true,
  "scan_scripts": true,
  "auto_unload": true,
  "block_urls": true,
  "monitor_native_network": true,
  "trusted_scripts": [],
  "trusted_domains": ["wearedevs.net", "luaobfuscator.com"]
}
```

| Setting | Default | Description |
| --- | --- | --- |
| `enabled` | `true` | Enable monitoring. |
| `scan_scripts` | `true` | Scan script files at startup. |
| `auto_unload` | `true` | Queue detected scripts for unloading on the main thread. |
| `block_urls` | `true` | Block inspected requests to detected URLs. |
| `monitor_native_network` | `true` | Attempt to hook native socket and TLS functions. |
| `trusted_scripts` | `[]` | Trusted filenames, paths, SHA-256 hashes, or `sha256:<hash>` entries. |
| `trusted_domains` | `wearedevs.net`, `luaobfuscator.com` | Trusted domains, including their subdomains. |

Domains are normalized and validated; `*.example.com` is treated as `example.com`. Use an empty list to trust no domains. Legacy keys `scan_suspicious_scripts`, `automatically_unload_detected_scripts`, `block_detected_urls`, and `hook_native_net` are still read, but settings are saved under the current names.

## Request logs

When a monitored call contains a detected URL, available request details are appended to `FuckKeylogger-requests.log` beside the normal log, including for requests blocked at the interception point. Headers are shown on separate lines and JSON bodies are indented automatically. For readability, control bytes other than newlines and tabs are omitted and non-breaking spaces are displayed as ordinary spaces. This display is not byte-for-byte evidence; line breaks and other text in a request can resemble log fields. The original captured data is also saved to `FuckKeylogger-requests.jsonl`, one JSON record per line, with `\xHH` byte escapes for backslashes, control and non-ASCII bytes.

Both files contain **unredacted** data: passwords, authorization tokens, cookies and personal information may be recorded. Protect and delete them as sensitive data. New files are created with mode `0600` where supported; existing file permissions are not changed. Captures have no automatic retention or rotation and may consume substantial storage and memory. Captures may be duplicated when a request passes through multiple hooks.

Lua strings and table entry counts have no configured capture-size limit. Cyclic tables, tables nested beyond 64 levels, and tables that cannot be inspected safely are marked as unsupported and set `truncated` to true. Other unsupported values and streaming functions are marked rather than executed.

Lua captures inspect visible `headers`, `body`, `data` and `source` fields and the LuaSocket `request(url, body)` form. They do not necessarily represent the final wire request: clients can add headers or encode data later, and streamed bodies cannot be read in advance without consuming them. Native HTTP/1 captures contain the request header and any body fragment already in the buffered data; later writes are not captured, and the existing native buffer is limited to 16 KiB. Native interception does not cover every protocol or network implementation listed below. Absence of a body fragment does not mean the request has no body. No response data is captured.

## Coverage and limitations

- Detection is based on literal `http://`, `https://`, `ws://`, and `wss://` URLs; bytecode is not decoded and encrypted or obfuscated strings are not recovered. Startup scans read at most 1 MiB per file unless a trusted-script hash is needed.
- LuaSocket and LuaSec request tables with a `host` are checked as well as URL strings. Direct HTTP/1 writes are assembled up to 16 KiB of headers. Fragments sent before the headers are complete cannot be retracted; partial writes can also evade inspection.
- The lua-http wrappers check constructor arguments and the request host at `:go()`, including redirected requests that use the wrapped method. This does not cover every lower-level lua-http API or changes made during a request. Lua-cURL `:setopt_url()`, generic `:setopt()`, FFI calls, and other WebSocket APIs are not covered by the additional wrappers. A blocked constructor returns `nil` and an error message.
- Lua wrappers require a guarded state and may miss functions cached before installation, later replacement of wrapped functions, and independent worker states such as effil. Native hooks may still observe some of that traffic.
- Native TLS inspection requires an exported symbol that can be hooked. Traffic may be sent before a newly loaded library is discovered. HTTP/2, HTTP/3, mbedTLS, and hidden or statically linked TLS implementations are not covered by these TLS hooks. Other network paths and runtime-constructed URLs can be missed.
- Native calls do not reliably identify the originating Lua script, so automatic unloading may not be possible. A blocked `SSL_write_ex` returns `0` with `errno` set to `EACCES`; the TLS library's `SSL_get_error` state is not synthesized.

## C API

The combined artifact includes `FuckKeyloggerAPI.h`. `FuckKeylogger_GetAPI()` returns the version 4 interface with settings, counters, config reload, buffer inspection, and accessors for the last detected URL and pending unload requests. Check `struct_size` and `api_version` before using the interface.

`inspect_lua_buffer` returns `1` for a flagged buffer, `0` for a clean one, and `-1` on failure. The unload and URL accessors return `1` when a value is available, `0` when there is none, and `-1` if the output buffer is too small or the call fails. A pending unload request stays queued when the buffer is too small. The native dispatcher handles automatic unloads; the accessor remains available for compatibility.

## Build

### Windows `.asi` (32-bit x86)

Requirements: CMake 3.21 or newer, Ninja, and either MinGW-w64 (`i686-w64-mingw32-g++-posix`) or MSVC (Win32 / x86).

```bash
cmake -S . -B build-win32 -G Ninja \
  -DCMAKE_SYSTEM_NAME=Windows \
  -DCMAKE_SYSTEM_PROCESSOR=x86 \
  -DCMAKE_C_COMPILER=i686-w64-mingw32-gcc-posix \
  -DCMAKE_CXX_COMPILER=i686-w64-mingw32-g++-posix \
  -DCMAKE_RC_COMPILER=i686-w64-mingw32-windres \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-win32 --target FuckKeylogger --parallel 2
```

This produces `build-win32/FuckKeylogger.asi` with a statically linked C/C++ runtime (no external MinGW or LuaJIT DLL dependencies).

### Android `.so`

Requirements: CMake 3.21 or newer, Ninja, Android NDK r30, Android API 21, and the static C++ runtime.

```bash
cmake -S . -B build-arm64 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-21 \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-arm64 --target FuckKeylogger --parallel 2
```

For 32-bit devices, use `-DANDROID_ABI=armeabi-v7a`. Release builds enable stack protection, fortified libc calls, full RELRO, a non-executable stack, hidden symbols, and section garbage collection. ARM64 output is aligned for 16 KiB pages. Hook trampolines are made executable only after they have been populated.

The shared library does not link LuaJIT, MonetLoader, or an external crypto library as a `DT_NEEDED` dependency. The AML interface declaration must keep its virtual method order to match the loader ABI.
