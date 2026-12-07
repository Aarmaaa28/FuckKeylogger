# FuckKeylogger

FuckKeylogger is an AML mod for MonetLoader-compatible Lua runtimes on Android. It scans Lua files and watched network calls for HTTP and HTTPS URLs. It can block a request or unload the script that triggered the alert directly from the native mod.

It does not hook game packets or rewrite responses.

## Features

- Scans `.lua` and `.luac` files in MonetLoader and MoonLoader script folders at startup. The `lib` folder is skipped.
- Checks Lua source through hooked LuaJIT or Lua loader functions.
- Wraps common Lua HTTP and socket modules.
- Hooks native `send`, `sendto`, and `SSL_write` calls when the functions are available.
- Detects literal HTTP and HTTPS URLs.
- Skips trusted scripts and domains. The default trusted domains are `wearedevs.net` and `luaobfuscator.com`.
- Blocks flagged requests when URL blocking is enabled.
- Unloads flagged scripts from `libFuckKeylogger.so` when automatic unloading is enabled.
- Keeps `FuckKeylogger.lua` for settings, UI, and a trusted main-thread boundary; it does not poll unload requests or call `:unload()`.
- Provides a `/fkl` settings window when mimgui is available.
- Includes its own SHA-256 code. The built library does not need LuaJIT, MonetLoader, or an external crypto library as a `DT_NEEDED` dependency.

## Limits

FuckKeylogger only finds literal URLs. It does not decode Lua bytecode, decrypt strings, or bypass obfuscation. Startup scans read up to 1 MiB per file unless the file must be hashed for a trusted-script check.

LuaSocket and LuaSec request tables with a `host` are checked as well as URL strings. For direct socket writes, HTTP/1 headers are assembled across writes (up to 16 KiB). A blocked connection stays blocked until it is closed. Earlier fragments may already have been sent before the headers are complete; this is not a firewall and cannot retract them. Partial writes, non-HTTP/1 protocols, unhooked TLS libraries and other network paths can still evade inspection.

URLs built at runtime, custom network stacks, and calls that are not hooked can be missed. A URL alone does not prove that a script is malicious. Legitimate scripts can be flagged, so add them to `trusted_scripts` when needed.

## Install

1. Copy `libFuckKeylogger.so` into the game's AML mods folder for the matching ABI.
2. Copy `FuckKeylogger.lua` into the top-level `monetloader` scripts folder.
3. Start the game and wait for SA-MP to load.
4. Enter `/fkl` to open settings when mimgui is available.

Builds are available for `armeabi-v7a` and `arm64-v8a`.

Alerts appear in SA-MP chat. Blocked requests also show an AML toast. Settings changes, trust-list updates, and startup scan results are reported in chat.

## Configuration

Settings are saved atomically in `FuckKeylogger.json` using a same-directory temporary file and rename. Logs are saved in `FuckKeylogger.log`.

If a MonetLoader or MoonLoader folder is found, FuckKeylogger uses its `security` and `logs` subfolders. Otherwise, it uses the AML config path or app storage.

```json
{
  "enabled": true,
  "scan_scripts": true,
  "auto_unload": true,
  "block_urls": true,
  "monitor_native_network": true,
  "trusted_scripts": [],
  "trusted_domains": [
    "wearedevs.net",
    "luaobfuscator.com"
  ]
}
```

| Key | Default | Purpose |
| --- | --- | --- |
| `enabled` | `true` | Turn monitoring on or off. |
| `scan_scripts` | `true` | Scan script files at startup. |
| `auto_unload` | `true` | Unload flagged scripts through the native main-thread dispatcher. |
| `block_urls` | `true` | Block inspected requests to flagged URLs. |
| `monitor_native_network` | `true` | Hook native socket and TLS functions when possible. |
| `trusted_scripts` | `[]` | Script filenames, paths, SHA-256 hashes, or `sha256:<hash>` entries. |
| `trusted_domains` | `wearedevs.net`, `luaobfuscator.com` | Domains to skip. Subdomains are included. |

Trusted domains are trimmed, lowercased, deduplicated, and checked for valid domain syntax. `*.example.com` is treated as `example.com`. Set the list to `[]` to trust no domains.

Older config keys are still read: `scan_suspicious_scripts`, `automatically_unload_detected_scripts`, `block_detected_urls`, and `hook_native_net`. Saved configs use the current names above.

The native mod queues an unload request and processes it on MonetLoader's main thread. MonetLoaderOSS 3.8.0 does not export a stable native script-unload function, so `libFuckKeylogger.so` uses the trusted companion Lua state as its main-thread execution boundary and invokes MonetLoader's own `script.list()` and `:unload()` bindings there. The watcher thread never calls Lua or destroys a script.

Matching tries immediately and retries for up to 15 seconds while a script is still loading. Exact paths are accepted; filenames and relative paths must identify one loaded script. Successful unloads suppress duplicate requests for 30 seconds. If no single loaded script matches, or MonetLoader cannot list or unload it, the native mod reports the failure in chat. `FuckKeylogger.lua` only keeps its trusted state alive for the UI and this main-thread boundary.

## Build

Requirements:

- CMake 3.21 or newer
- Android NDK r30
- Android API 21
- Static C++ runtime

```bash
cmake -S . -B build-arm64 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-21 \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release

cmake --build build-arm64 --target FuckKeylogger --parallel 2
```

Use `-DANDROID_ABI=armeabi-v7a` for the 32-bit build.

Release builds enable stack protection, fortified libc calls, full RELRO, a non-executable stack, hidden symbols, and section garbage collection. ARM64 output is explicitly aligned for 16 KB pages. Hook trampolines are allocated writable, populated, and then changed to read/execute; they are not kept in a shared RWX pool.

The `FuckKeylogger-all` CI artifact contains both ABI libraries, `monetloader/FuckKeylogger.lua`, and `include/FuckKeyloggerAPI.h`. The C ABI remains version 4. Its unload-request accessor is retained for ABI compatibility, but the bundled native dispatcher owns automatic unloading. If an unload-path or detected-URL buffer is too small, the related call returns `-1` instead of returning truncated data. A rejected unload request stays in the queue.
