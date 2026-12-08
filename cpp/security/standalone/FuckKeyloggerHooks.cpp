#include "FuckKeylogger.h"
#include "FuckKeyloggerConnection.h"
#include "FuckKeyloggerInternal.h"
#include "FuckKeyloggerReader.h"

#include "hook/monethook.h"
#include "lua.h"
#include "rapidjson/stringbuffer.h"
#include "rapidjson/writer.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <exception>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#ifdef _WIN32
#include "FuckKeyloggerWinNet.h"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

bool hook_succeeded(monethook::detail::hook_result r)
{
  return r == monethook::detail::hook_result::success;
}

std::atomic<bool> g_stop_requested { false };
std::atomic<bool> g_luajit_hooked { false };
std::atomic<bool> g_native_net_hooked { false };
std::thread g_watcher_thread;
std::mutex g_watcher_mutex;
bool g_hooks_restore_failed = false;
std::mutex g_watcher_wait_mutex;
std::condition_variable g_watcher_wait_cv;

std::mutex g_hooked_addrs_mutex;
std::unordered_set<std::uintptr_t> g_hooked_addrs;

bool mark_address_hooked(std::uintptr_t addr)
{
  if (addr == 0) return false;
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  return g_hooked_addrs.insert(addr).second;
}

void unmark_address_hooked(std::uintptr_t addr)
{
  if (addr == 0) return;
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  g_hooked_addrs.erase(addr);
}

template <typename Hook>
bool mark_address_and_apply(std::uintptr_t addr, Hook& hook)
{
  if (!mark_address_hooked(addr)) return false;
  if (hook_succeeded(hook.apply()) || hook.applied()) return true;
  unmark_address_hooked(addr);
  return false;
}

template <typename Hook>
bool restore_hook(Hook& hook)
{
  if (!hook.applied()) return true;
  const std::uintptr_t address = hook.address();
  if (!hook_succeeded(hook.restore())) {
    fuckkeylogger::core::log_error("Could not restore the hook at %p.", reinterpret_cast<void*>(address));
    return false;
  }
  unmark_address_hooked(address);
  using hook_type = Hook;
  hook = hook_type {};
  return true;
}

struct lua_api_table {
  int (*loadx)(lua_State*, lua_Reader, void*, const char*, const char*) = nullptr;
  int (*load)(lua_State*, lua_Reader, void*, const char*) = nullptr;
  int (*loadbufferx)(lua_State*, const char*, size_t, const char*, const char*) = nullptr;
  int (*loadbuffer)(lua_State*, const char*, size_t, const char*) = nullptr;
  int (*loadfilex)(lua_State*, const char*, const char*) = nullptr;
  int (*loadfile)(lua_State*, const char*) = nullptr;
  int (*gettop)(lua_State*) = nullptr;
  void (*settop)(lua_State*, int) = nullptr;
  int (*checkstack)(lua_State*, int) = nullptr;
  int (*type)(lua_State*, int) = nullptr;
  int (*next)(lua_State*, int) = nullptr;
  int (*getstack)(lua_State*, int, lua_Debug*) = nullptr;
  int (*getinfo)(lua_State*, const char*, lua_Debug*) = nullptr;
  const char* (*tolstring)(lua_State*, int, size_t*) = nullptr;
  int (*toboolean)(lua_State*, int) = nullptr;
  lua_CFunction (*tocfunction)(lua_State*, int) = nullptr;
  const void* (*topointer)(lua_State*, int) = nullptr;
  void (*pushnil)(lua_State*) = nullptr;
  void (*pushboolean)(lua_State*, int) = nullptr;
  void (*pushinteger)(lua_State*, lua_Integer) = nullptr;
  void (*pushlstring)(lua_State*, const char*, size_t) = nullptr;
  void (*pushstring)(lua_State*, const char*) = nullptr;
  void (*pushvalue)(lua_State*, int) = nullptr;
  void (*pushcclosure)(lua_State*, lua_CFunction, int) = nullptr;
  void (*getfield)(lua_State*, int, const char*) = nullptr;
  void (*rawget)(lua_State*, int) = nullptr;
  void (*rawgeti)(lua_State*, int, int) = nullptr;
  void (*rawset)(lua_State*, int) = nullptr;
  int (*rawequal)(lua_State*, int, int) = nullptr;
  int (*ref)(lua_State*, int) = nullptr;
  void (*unref)(lua_State*, int, int) = nullptr;
  void (*createtable)(lua_State*, int, int) = nullptr;
  int (*getmetatable)(lua_State*, int) = nullptr;
  int (*pcall)(lua_State*, int, int, int) = nullptr;
  void (*call)(lua_State*, int, int) = nullptr;
  int (*resume)(lua_State*, int) = nullptr;
  void (*close)(lua_State*) = nullptr;
  int (*error)(lua_State*) = nullptr;
};

lua_api_table g_lua;

class lua_stack_restore {
 public:
  lua_stack_restore(lua_State* state, int top) noexcept : state_(state), top_(top) {}
  ~lua_stack_restore()
  {
    if (state_ && g_lua.settop) g_lua.settop(state_, top_);
  }

  lua_stack_restore(const lua_stack_restore&) = delete;
  lua_stack_restore& operator=(const lua_stack_restore&) = delete;

 private:
  lua_State* state_;
  int top_;
};

void get_table_field(lua_State* state, int index, const char* name)
{
  if (index < 0 && index > LUA_REGISTRYINDEX) index = g_lua.gettop(state) + index + 1;
  g_lua.pushstring(state, name);
  if (g_lua.type(state, index) == LUA_TTABLE) g_lua.rawget(state, index);
  else {
    g_lua.settop(state, g_lua.gettop(state) - 1);
    g_lua.getfield(state, index, name);
  }
}

void get_indexed_field(lua_State* state, int index, const char* name)
{
  if (index < 0 && index > LUA_REGISTRYINDEX) index = g_lua.gettop(state) + index + 1;
  g_lua.getfield(state, index, name);
}

class atomic_flag_release {
 public:
  explicit atomic_flag_release(std::atomic_flag& flag) noexcept : flag_(flag) {}
  ~atomic_flag_release() { flag_.clear(std::memory_order_release); }

  atomic_flag_release(const atomic_flag_release&) = delete;
  atomic_flag_release& operator=(const atomic_flag_release&) = delete;

 private:
  std::atomic_flag& flag_;
};

constexpr int kLuaNoRef = -2;

struct lua_field_binding {
  int table_ref = kLuaNoRef;
  int original_ref = kLuaNoRef;
  int replacement_ref = kLuaNoRef;
  std::string key;
};

std::mutex g_states_mutex;
std::unordered_map<lua_State*, std::string> g_state_labels;
std::unordered_set<lua_State*> g_lua_api_states;
std::unordered_set<lua_State*> g_guarded_states;
std::unordered_map<lua_State*, std::vector<lua_field_binding>> g_lua_field_bindings;
std::atomic<lua_State*> g_last_guarded_state { nullptr };
thread_local unsigned g_lua_load_depth = 0;
thread_local bool g_in_lua_guard = false;

void unref_lua_value(lua_State* state, int& ref)
{
  if (state && ref != kLuaNoRef && g_lua.unref) g_lua.unref(state, LUA_REGISTRYINDEX, ref);
  ref = kLuaNoRef;
}

template <typename PushReplacement>
void bind_lua_field(lua_State* state, int table, const char* key, lua_CFunction function,
    PushReplacement&& push_replacement)
{
  if (table < 0 && table > LUA_REGISTRYINDEX) table = g_lua.gettop(state) + table + 1;
  const int saved_top = g_lua.gettop(state);
  lua_stack_restore restore_stack(state, saved_top);
  lua_field_binding binding;
  binding.key = key;
  try {
    get_table_field(state, table, key);
    binding.original_ref = g_lua.ref(state, LUA_REGISTRYINDEX);
    g_lua.pushvalue(state, table);
    binding.table_ref = g_lua.ref(state, LUA_REGISTRYINDEX);
    if (function) {
      g_lua.rawgeti(state, LUA_REGISTRYINDEX, binding.original_ref);
      g_lua.pushcclosure(state, function, 1);
    } else {
      push_replacement();
    }
    binding.replacement_ref = g_lua.ref(state, LUA_REGISTRYINDEX);
    g_lua.pushstring(state, key);
    g_lua.rawgeti(state, LUA_REGISTRYINDEX, binding.replacement_ref);
    g_lua.rawset(state, table);
    {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      g_lua_field_bindings[state].push_back(std::move(binding));
    }
  } catch (...) {
    unref_lua_value(state, binding.replacement_ref);
    unref_lua_value(state, binding.table_ref);
    unref_lua_value(state, binding.original_ref);
    throw;
  }
}

void bind_lua_function_field(lua_State* state, int table, const char* key, lua_CFunction function)
{
  bind_lua_field(state, table, key, function, [] {});
}

bool restore_lua_state_wrappers(lua_State* state)
{
  if (!state) return true;
  if (!g_lua.gettop || !g_lua.settop || !g_lua.rawgeti || !g_lua.rawget
      || !g_lua.rawset || !g_lua.rawequal || !g_lua.pushstring || !g_lua.unref) {
    return false;
  }
  std::vector<lua_field_binding> bindings;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    auto it = g_lua_field_bindings.find(state);
    if (it == g_lua_field_bindings.end()) return true;
    bindings = std::move(it->second);
    g_lua_field_bindings.erase(it);
  }
  if (bindings.empty()) return true;

  for (auto it = bindings.rbegin(); it != bindings.rend(); ++it) {
    const int saved_top = g_lua.gettop(state);
    lua_stack_restore restore_stack(state, saved_top);
    g_lua.rawgeti(state, LUA_REGISTRYINDEX, it->replacement_ref);
    const int replacement = g_lua.gettop(state);
    g_lua.rawgeti(state, LUA_REGISTRYINDEX, it->table_ref);
    const int table = g_lua.gettop(state);
    g_lua.pushstring(state, it->key.c_str());
    g_lua.rawget(state, table);
    if (g_lua.rawequal(state, -1, replacement)) {
      g_lua.pushstring(state, it->key.c_str());
      g_lua.rawgeti(state, LUA_REGISTRYINDEX, it->original_ref);
      g_lua.rawset(state, table);
    }
    unref_lua_value(state, it->replacement_ref);
    unref_lua_value(state, it->table_ref);
    unref_lua_value(state, it->original_ref);
  }
  return true;
}

bool restore_all_lua_wrappers()
{
  std::vector<lua_State*> states;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    states.reserve(g_lua_field_bindings.size());
    for (const auto& [state, bindings] : g_lua_field_bindings) {
      if (!bindings.empty()) states.push_back(state);
    }
  }
  bool restored = true;
  for (lua_State* state : states) restored = restore_lua_state_wrappers(state) && restored;
  return restored;
}

class lua_guard_install_scope {
 public:
  explicit lua_guard_install_scope(lua_State* state) noexcept
      : state_(state), previous_guard_state_(g_in_lua_guard)
  {
    g_in_lua_guard = true;
  }

  ~lua_guard_install_scope()
  {
    g_in_lua_guard = previous_guard_state_;
    if (committed_) return;

    {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      g_guarded_states.erase(state_);
    }
    lua_State* expected = state_;
    g_last_guarded_state.compare_exchange_strong(expected, nullptr, std::memory_order_relaxed);
  }

  lua_guard_install_scope(const lua_guard_install_scope&) = delete;
  lua_guard_install_scope& operator=(const lua_guard_install_scope&) = delete;

  void commit() noexcept { committed_ = true; }

 private:
  lua_State* state_;
  bool previous_guard_state_;
  bool committed_ { false };
};

struct queued_samp_chat_message {
  std::string text;
  std::uint32_t color;
};
std::mutex g_samp_chat_queue_mutex;
std::deque<queued_samp_chat_message> g_samp_chat_queue;
std::atomic_flag g_samp_chat_flush_active = ATOMIC_FLAG_INIT;

void queue_samp_chat_message(std::string_view text, std::uint32_t color)
{
  if (text.empty()) return;
  std::lock_guard<std::mutex> lock(g_samp_chat_queue_mutex);
  if (g_samp_chat_queue.size() >= 64) g_samp_chat_queue.pop_front();
  g_samp_chat_queue.push_back({ std::string(text), color & 0xFFFFFFu });
}

bool has_lua_wrap_api()
{
  return g_lua.gettop && g_lua.settop && g_lua.type && g_lua.tolstring
      && g_lua.toboolean && g_lua.pushnil && g_lua.pushboolean
      && g_lua.pushinteger && g_lua.pushlstring && g_lua.pushstring && g_lua.pushvalue
      && g_lua.pushcclosure && g_lua.getfield && g_lua.rawget && g_lua.rawgeti && g_lua.rawset
      && g_lua.rawequal && g_lua.ref && g_lua.unref
      && g_lua.createtable && g_lua.getmetatable && g_lua.pcall;
}

bool has_lua_loader_api()
{
  return g_lua.loadx || g_lua.load || g_lua.loadbufferx || g_lua.loadbuffer
      || g_lua.loadfilex || g_lua.loadfile;
}

std::string lua_state_label(lua_State* L)
{
  std::lock_guard<std::mutex> lock(g_states_mutex);
  auto it = g_state_labels.find(L);
  return it != g_state_labels.end() ? it->second : std::string("lua_state");
}

int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc);

std::string read_script_path_field(lua_State* L, int script_index)
{
  get_indexed_field(L, script_index, "path");
  if (g_lua.type(L, -1) != LUA_TSTRING) return {};
  size_t path_len = 0;
  const char* path_data = g_lua.tolstring(L, -1, &path_len);
  return path_data ? std::string(path_data, path_len) : std::string {};
}

std::string monetloader_script_path(lua_State* L)
{
  if (!L || !g_lua.gettop || !g_lua.settop || !g_lua.getfield || !g_lua.type || !g_lua.tolstring) return {};
  const int saved_top = g_lua.gettop(L);
  if (g_lua.checkstack && !g_lua.checkstack(L, 4)) return {};

  get_indexed_field(L, LUA_GLOBALSINDEX, "script");
  const int script_type = g_lua.type(L, -1);
  if (script_type == LUA_TTABLE || script_type == LUA_TUSERDATA) {
    get_indexed_field(L, -1, "this");
    const int info_type = g_lua.type(L, -1);
    if (info_type == LUA_TTABLE || info_type == LUA_TUSERDATA) {
      std::string path = read_script_path_field(L, -1);
      if (!path.empty()) {
        g_lua.settop(L, saved_top);
        return path;
      }
    }
  }
  g_lua.settop(L, saved_top);

  get_indexed_field(L, LUA_GLOBALSINDEX, "thisScript");
  if (g_lua.type(L, -1) == LUA_TFUNCTION) {
    const bool previous = g_in_lua_guard;
    g_in_lua_guard = true;
    const int status = call_orig_pcall(L, 0, 1, 0);
    g_in_lua_guard = previous;
    if (status == LUA_OK && (g_lua.type(L, -1) == LUA_TTABLE || g_lua.type(L, -1) == LUA_TUSERDATA)) {
      std::string path = read_script_path_field(L, -1);
      g_lua.settop(L, saved_top);
      return path;
    }
  }
  g_lua.settop(L, saved_top);
  return {};
}

bool is_companion_path(std::string_view path)
{
  std::string normalized(path);
  while (!normalized.empty() && (normalized.front() == '@' || normalized.front() == '=')) normalized.erase(normalized.begin());
  std::replace(normalized.begin(), normalized.end(), '\\', '/');
  for (const std::string_view suffix : { "monetloader/fuckkeylogger.lua", "moonloader/fuckkeylogger.lua" }) {
    if (!fuckkeylogger::detail::ends_with_ascii_case_insensitive(normalized, suffix)) continue;
    const std::size_t suffix_start = normalized.size() - suffix.size();
    if (suffix_start == 0 || normalized[suffix_start - 1] == '/') return true;
  }
  return false;
}

bool is_companion_script(lua_State* L)
{
  std::string path = monetloader_script_path(L);
  if (path.empty()) path = lua_state_label(L);
  return is_companion_path(path);
}

std::string lua_source_label(const lua_Debug& frame)
{
  if (!frame.what || std::strcmp(frame.what, "C") == 0 || !frame.source) return {};

  std::string_view source(frame.source);
  if (!source.empty() && (source.front() == '@' || source.front() == '=')) source.remove_prefix(1);
  if (source.empty() || source == "[C]") return {};
  return std::string(source);
}

std::string lua_function_source(lua_State* L, int function_index)
{
  if (!L || !g_lua.getinfo || !g_lua.gettop || !g_lua.settop || !g_lua.pushvalue || !g_lua.type) return {};

  const int saved_top = g_lua.gettop(L);
  if (function_index <= 0 || function_index > saved_top || g_lua.type(L, function_index) != LUA_TFUNCTION) return {};
  g_lua.pushvalue(L, function_index);
  lua_Debug frame {};
  const int found = g_lua.getinfo(L, ">S", &frame);
  g_lua.settop(L, saved_top);
  return found ? lua_source_label(frame) : std::string {};
}

std::string active_lua_source(lua_State* L)
{
  if (!L || !g_lua.getstack || !g_lua.getinfo) return {};

  for (int level = 0; level < 32; ++level) {
    lua_Debug frame {};
    if (!g_lua.getstack(L, level, &frame)) break;
    if (!g_lua.getinfo(L, "S", &frame)) continue;
    std::string source = lua_source_label(frame);
    if (!source.empty()) return source;
  }
  return {};
}

std::string lua_context_label(lua_State* L)
{
  if (L) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    const auto found = g_state_labels.find(L);
    if (found != g_state_labels.end() && !found->second.empty() && found->second.front() != '<'
        && (found->second.find('/') != std::string::npos || found->second.find('\\') != std::string::npos)) {
      return found->second;
    }
  }
  std::string path = monetloader_script_path(L);
  if (!path.empty()) return path;
  std::string source = active_lua_source(L);
  return source.empty() ? lua_state_label(L) : source;
}

std::string pending_lua_call_context(lua_State* L, int nargs, const char* fallback)
{
  std::string source;
  if (L && g_lua.gettop) source = lua_function_source(L, g_lua.gettop(L) - nargs);
  if (source.empty()) source = active_lua_source(L);
  return source.empty() ? std::string(fallback) : source;
}

void flush_samp_chat_messages(lua_State* L)
{
  if (!L || !g_lua.gettop || !g_lua.settop || !g_lua.getfield || !g_lua.type
      || !g_lua.pushvalue || !g_lua.pushlstring || !g_lua.pushinteger
      || g_samp_chat_flush_active.test_and_set(std::memory_order_acquire)) return;

  atomic_flag_release flush_lock(g_samp_chat_flush_active);
  const int saved_top = g_lua.gettop(L);
  lua_stack_restore restore_stack(L, saved_top);
  if (g_lua.checkstack && !g_lua.checkstack(L, 4)) return;

  get_table_field(L, LUA_GLOBALSINDEX, "sampAddChatMessage");
  const bool has_lua_chat = g_lua.type(L, -1) == LUA_TFUNCTION;
  const int function_index = g_lua.gettop(L);
  while (true) {
    queued_samp_chat_message message;
    {
      std::lock_guard<std::mutex> lock(g_samp_chat_queue_mutex);
      if (g_samp_chat_queue.empty()) break;
      message = std::move(g_samp_chat_queue.front());
      g_samp_chat_queue.pop_front();
    }

    bool sent = false;
    if (has_lua_chat) {
      g_lua.pushvalue(L, function_index);
      g_lua.pushlstring(L, message.text.data(), message.text.size());
      g_lua.pushinteger(L, static_cast<lua_Integer>(message.color));
      int status = LUA_ERRRUN;
      {
        struct lua_guard_state_restore {
          bool previous;
          lua_guard_state_restore() : previous(g_in_lua_guard) { g_in_lua_guard = true; }
          ~lua_guard_state_restore() { g_in_lua_guard = previous; }
        } guard_state;
        status = call_orig_pcall(L, 2, 0, 0);
      }
      g_lua.settop(L, function_index);
      sent = status == LUA_OK;
    }
#ifdef _WIN32
    if (!sent) sent = fuckkeylogger::hooks::win::try_send_samp_chat_message(message.text, message.color);
#endif
    if (!sent) {
      std::lock_guard<std::mutex> lock(g_samp_chat_queue_mutex);
      if (g_samp_chat_queue.size() >= 64) g_samp_chat_queue.pop_back();
      g_samp_chat_queue.push_front(std::move(message));
      break;
    }
  }
}

bool inspect_and_handle_urls(lua_State* L, std::string_view raw, std::string_view layer, std::vector<fuckkeylogger::detected_url>* found = nullptr)
{
  if (raw.empty() || !fuckkeylogger::core::is_enabled()) return false;
  auto urls = fuckkeylogger::core::extract_urls(raw, layer);
  if (urls.empty()) return false;
  if (found) found->insert(found->end(), urls.begin(), urls.end());
  const std::string context = lua_context_label(L);
  bool blocked = false;
  for (const auto& url : urls) {
    const bool block = fuckkeylogger::core::should_block_url(url);
    fuckkeylogger::core::record_detected_url(url, context, block);
    blocked = blocked || block;
  }
  fuckkeylogger::core::request_script_unload(context);
  return blocked;
}

using request_json = rapidjson::Writer<rapidjson::StringBuffer>;

// Escape arbitrary bytes without losing the distinction between a byte escape and a literal backslash.
std::string request_bytes(std::string_view value)
{
  const std::size_t size = value.size();
  std::string result;
  result.reserve(size);
  constexpr char digits[] = "0123456789abcdef";
  for (std::size_t i = 0; i < size; ++i) {
    const auto ch = static_cast<unsigned char>(value[i]);
    if (ch >= 0x20 && ch < 0x7f && ch != '\\') result.push_back(static_cast<char>(ch));
    else {
      result.append("\\x");
      result.push_back(digits[ch >> 4]);
      result.push_back(digits[ch & 15]);
    }
  }
  return result;
}

struct request_capture_limits {
  std::unordered_set<const void*> active_tables;
  bool truncated = false;
};

void write_request_value(lua_State* L, int index, request_json& writer,
    request_capture_limits& limits, unsigned depth)
{
  if (index < 0) index = g_lua.gettop(L) + index + 1;
  const int type = g_lua.type(L, index);
  if (type == LUA_TSTRING || type == LUA_TNUMBER) {
    // lua_tolstring can replace a numeric key, invalidating the next lua_next call.
    g_lua.pushvalue(L, index);
    size_t len = 0;
    const char* value = g_lua.tolstring(L, -1, &len);
    const std::string encoded = value ? request_bytes(std::string_view(value, len)) : std::string();
    g_lua.settop(L, g_lua.gettop(L) - 1);
    writer.String(encoded.data(), static_cast<rapidjson::SizeType>(encoded.size()));
  } else if (type == LUA_TBOOLEAN) {
    writer.Bool(g_lua.toboolean(L, index) != 0);
  } else if (type == LUA_TTABLE && depth < 64 && g_lua.next && g_lua.topointer &&
      (!g_lua.checkstack || g_lua.checkstack(L, 4)) &&
      limits.active_tables.insert(g_lua.topointer(L, index)).second) {
    // Remove the table after traversal so shared tables can be recorded again.
    const void* table = g_lua.topointer(L, index);
    writer.StartArray();
    g_lua.pushnil(L);
    while (g_lua.next(L, index)) {
      writer.StartObject();
      writer.Key("key"); write_request_value(L, -2, writer, limits, depth + 1);
      writer.Key("value"); write_request_value(L, -1, writer, limits, depth + 1);
      writer.EndObject();
      g_lua.settop(L, g_lua.gettop(L) - 1);
    }
    writer.EndArray();
    limits.active_tables.erase(table);
  } else {
    // Calling a source function here would consume the request stream.
    writer.String(type == LUA_TFUNCTION ? "[stream unavailable]" : "[unsupported value]");
    if (type == LUA_TTABLE) limits.truncated = true;
  }
}

void record_lua_request(lua_State* L, int nargs, int max_arguments,
    const std::vector<fuckkeylogger::detected_url>& urls)
{
  if (!g_lua.next || (g_lua.checkstack && !g_lua.checkstack(L, 20))) return;
  const int top = g_lua.gettop(L);
  lua_stack_restore restore(L, top);
  rapidjson::StringBuffer buffer;
  request_json writer(buffer);
  request_capture_limits limits;
  writer.StartObject();
  writer.Key("source"); writer.String("lua");
  writer.Key("timestamp_unix"); writer.Int64(std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()));
  writer.Key("urls"); writer.StartArray();
  for (const auto& url : urls) {
    const std::string encoded = request_bytes(url.url);
    writer.String(encoded.data(), static_cast<rapidjson::SizeType>(encoded.size()));
  }
  writer.EndArray();
  writer.Key("script");
  const std::string context = request_bytes(lua_context_label(L));
  writer.String(context.data(), static_cast<rapidjson::SizeType>(context.size()));
  writer.Key("arguments"); writer.StartArray();
  for (int idx = 1; idx <= std::min(nargs, max_arguments); ++idx) {
    if (g_lua.type(L, idx) != LUA_TTABLE) continue;
    writer.StartObject();
    writer.Key("index"); writer.Int(idx);
    for (const char* field : { "headers", "body", "data", "source" }) {
      get_table_field(L, idx, field);
      if (g_lua.type(L, -1) != LUA_TNIL) {
        writer.Key(field);
        write_request_value(L, -1, writer, limits, 0);
      }
      g_lua.settop(L, top);
    }
    writer.EndObject();
  }
  writer.EndArray();
  if (nargs >= 2 && g_lua.type(L, 1) == LUA_TSTRING && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t length = 0;
    const char* url = g_lua.tolstring(L, 1, &length);
    if (url && (fuckkeylogger::detail::starts_with_ascii_case_insensitive(std::string_view(url, length), "http://")
        || fuckkeylogger::detail::starts_with_ascii_case_insensitive(std::string_view(url, length), "https://"))) {
      writer.Key("body"); write_request_value(L, 2, writer, limits, 0);
    }
  }
  writer.Key("truncated"); writer.Bool(limits.truncated);
  writer.EndObject();
  fuckkeylogger::core::record_request_details(std::string_view(buffer.GetString(), buffer.GetSize()));
}

void record_native_request(std::string_view payload, std::string_view layer,
    const std::vector<fuckkeylogger::detected_url>& urls, std::string_view context)
{
  rapidjson::StringBuffer buffer;
  request_json writer(buffer);
  bool truncated = false;
  const std::size_t crlf = payload.find("\r\n\r\n");
  const std::size_t lf = payload.find("\n\n");
  const bool use_crlf = crlf != std::string_view::npos && (lf == std::string_view::npos || crlf <= lf);
  const std::size_t end = use_crlf ? crlf : lf;
  if (end == std::string_view::npos) return;
  const std::size_t body_start = end + (use_crlf ? 4 : 2);
  writer.StartObject();
  writer.Key("source"); writer.String(layer.data(), static_cast<rapidjson::SizeType>(layer.size()));
  writer.Key("timestamp_unix"); writer.Int64(std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()));
  writer.Key("context");
  const std::string encoded_context = request_bytes(context);
  writer.String(encoded_context.data(), static_cast<rapidjson::SizeType>(encoded_context.size()));
  writer.Key("urls"); writer.StartArray();
  for (const auto& url : urls) {
    const std::string encoded = request_bytes(url.url);
    writer.String(encoded.data(), static_cast<rapidjson::SizeType>(encoded.size()));
  }
  writer.EndArray();
  writer.Key("headers");
  const std::string headers = request_bytes(payload.substr(0, end));
  writer.String(headers.data(), static_cast<rapidjson::SizeType>(headers.size()));
  writer.Key("body_available_in_capture"); writer.Bool(body_start < payload.size());
  if (body_start < payload.size()) {
    writer.Key("body_fragment");
    const std::string body = request_bytes(payload.substr(body_start));
    writer.String(body.data(), static_cast<rapidjson::SizeType>(body.size()));
  }
  writer.Key("truncated"); writer.Bool(truncated);
  writer.EndObject();
  fuckkeylogger::core::record_request_details(std::string_view(buffer.GetString(), buffer.GetSize()));
}

bool inspect_lua_http_arguments(lua_State* L, int max_arguments)
{
  int nargs = g_lua.gettop(L);
  int saved_top = nargs;
  bool should_block = false;
  std::vector<fuckkeylogger::detected_url> detected;

  auto check_str = [&](int idx) {
    if (g_lua.type(L, idx) == LUA_TSTRING) {
      size_t len = 0;
      const char* s = g_lua.tolstring(L, idx, &len);
      if (s && len > 0 && inspect_and_handle_urls(L, std::string_view(s, len), "lua_http", &detected)) should_block = true;
    }
  };

  for (int idx = 1; idx <= std::min(nargs, max_arguments); ++idx) {
    int t = g_lua.type(L, idx);
    if (t == LUA_TSTRING) {
      check_str(idx);
    } else if (t == LUA_TTABLE) {
      g_lua.getfield(L, idx, "url"); check_str(-1); g_lua.settop(L, saved_top);
      g_lua.getfield(L, idx, "uri"); check_str(-1); g_lua.settop(L, saved_top);
      if (g_lua.rawgeti) {
        g_lua.rawgeti(L, idx, 1); check_str(-1); g_lua.settop(L, saved_top);
        g_lua.rawgeti(L, idx, 10002); check_str(-1); g_lua.settop(L, saved_top);
      }
      get_table_field(L, idx, "host");
      if (g_lua.type(L, -1) == LUA_TSTRING) {
        size_t host_len = 0;
        const char* host = g_lua.tolstring(L, -1, &host_len);
        if (host && host_len > 0 && host_len <= 2048) {
          std::string endpoint = "http://";
          endpoint.append(host, host_len);
          endpoint.push_back('/');
          if (inspect_and_handle_urls(L, endpoint, "lua_http", &detected)) should_block = true;
        }
      }
      g_lua.settop(L, saved_top);
    }
  }

  if (!detected.empty()) record_lua_request(L, nargs, max_arguments, detected);
  return should_block;
}

int lua_fkl_http_fn_wrapper_impl(lua_State* L, int max_arguments)
{
  const int nargs = g_lua.gettop(L);
  if (inspect_lua_http_arguments(L, max_arguments)) {
    g_lua.pushnil(L);
    g_lua.pushstring(L, "This request was blocked by FuckKeylogger.");
    return 2;
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    std::string msg = err ? std::string(err, elen) : std::string("HTTP request failed.");
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushlstring(L, msg.data(), msg.size());
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}


int lua_fkl_http_fn_wrapper(lua_State* L) { return lua_fkl_http_fn_wrapper_impl(L, 3); }
int lua_fkl_uri_check(lua_State* L)
{
  g_lua.pushboolean(L, inspect_lua_http_arguments(L, 1));
  return 1;
}

struct request_origin {
  bool is_tls;
  std::string_view layer;
  std::string_view context;
  lua_State* lua = nullptr;
};

bool inspect_connection_http_buffer(std::uintptr_t conn_key, const void* buf, std::size_t len,
    const request_origin& origin)
{
  if (!buf || len == 0 || !fuckkeylogger::core::is_enabled()) return false;
  try {
    if (fuckkeylogger::core::is_enabled() && fuckkeylogger::hooks::detail::is_connection_blocked(conn_key)) return true;
    auto capture = fuckkeylogger::hooks::detail::capture_http_request(conn_key, buf, len);
    if (!capture) return false;
    auto urls = fuckkeylogger::core::analyze_http_payload(
        capture->payload, capture->host, origin.is_tls, origin.layer);
    if (urls.empty()) return false;
    // Keep the owned string alive while the context view is used below.
    const std::string lua_context = origin.lua ? lua_context_label(origin.lua) : std::string();
    const std::string_view context = lua_context.empty() ? origin.context : std::string_view(lua_context);
    record_native_request(capture->payload, origin.layer, urls, context);
    bool blocked = false;
    for (const auto& url : urls) {
      const bool block = fuckkeylogger::core::should_block_url(url);
      fuckkeylogger::core::record_detected_url(url, context, block);
      blocked = blocked || block;
    }
    if (!context.empty()) fuckkeylogger::core::request_script_unload(context);
    if (blocked) fuckkeylogger::hooks::detail::block_connection(conn_key);
    return blocked;
  } catch (...) {
    fuckkeylogger::core::log_warn("Could not inspect the outgoing HTTP request. It will be allowed.");
    return false;
  }
}

#ifdef _WIN32
bool inspect_win_http_buffer(std::uintptr_t conn_key, const void* buf, std::size_t len,
    bool is_tls, std::string_view layer, std::string_view context)
{
  return inspect_connection_http_buffer(conn_key, buf, len, { is_tls, layer, context });
}
#endif

std::uintptr_t lua_object_key(lua_State* L, int idx)
{
  return (g_lua.topointer && g_lua.gettop(L) >= idx) ? reinterpret_cast<std::uintptr_t>(g_lua.topointer(L, idx)) : 0;
}

int lua_fkl_socket_connect_sni_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* host = g_lua.tolstring(L, 2, &len);
    if (host && len > 0) fuckkeylogger::hooks::detail::set_connection_host(lua_object_key(L, 1), std::string_view(host, len));
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "Socket connection or SNI setup failed.");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_fkl_socket_close_wrapper(lua_State* L)
{
  const int nargs = g_lua.gettop(L);
  fuckkeylogger::hooks::detail::clear_connection_state(lua_object_key(L, 1));
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    size_t error_length = 0;
    const char* error = g_lua.tolstring(L, -1, &error_length);
    const std::string message = error ? std::string(error, error_length) : std::string("Socket close failed.");
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushlstring(L, message.data(), message.size());
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

template <bool IsTls>
int lua_fkl_socket_send_wrapper_impl(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  if (nargs >= 2 && g_lua.type(L, 2) == LUA_TSTRING) {
    size_t len = 0;
    const char* data = g_lua.tolstring(L, 2, &len);
    if (data && inspect_connection_http_buffer(lua_object_key(L, 1), data, len,
        { IsTls, "lua_sock_send", {}, L })) {
      g_lua.pushnil(L);
      g_lua.pushstring(L, "This request was blocked by FuckKeylogger.");
      return 2;
    }
  }
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushstring(L, "Socket send failed.");
    return 2;
  }
  return g_lua.gettop(L) - nargs;
}

int lua_fkl_socket_send_wrapper(lua_State* L) { return lua_fkl_socket_send_wrapper_impl<false>(L); }
int lua_fkl_ssl_send_wrapper(lua_State* L) { return lua_fkl_socket_send_wrapper_impl<true>(L); }

void wrap_socket_metatable(lua_State* L, int mt_idx, bool is_tls)
{
  if (!L || g_lua.type(L, mt_idx) != LUA_TTABLE) return;
  if (mt_idx < 0) mt_idx = g_lua.gettop(L) + mt_idx + 1;
  int saved_top = g_lua.gettop(L);

  auto wrap_methods_tbl = [&](int tbl_idx) {
    int base = g_lua.gettop(L);
    auto patch = [&](const char* method, lua_CFunction fn) {
      get_table_field(L, tbl_idx, method);
      if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
        bind_lua_function_field(L, tbl_idx, method, fn);
      }
      g_lua.settop(L, base);
    };
    patch("send", is_tls ? lua_fkl_ssl_send_wrapper : lua_fkl_socket_send_wrapper);
    patch("close", lua_fkl_socket_close_wrapper);
    patch("connect", lua_fkl_socket_connect_sni_wrapper);
    patch("sni", lua_fkl_socket_connect_sni_wrapper);
  };

  get_table_field(L, mt_idx, "__index");
  if (g_lua.type(L, -1) == LUA_TTABLE) wrap_methods_tbl(g_lua.gettop(L));
  g_lua.settop(L, saved_top);
  wrap_methods_tbl(mt_idx);
  g_lua.settop(L, saved_top);
}

void patch_socket_metatables(lua_State* L)
{
  if (!L) return;
  int saved_top = g_lua.gettop(L);
  for (const auto& [name, is_tls] : {
           std::pair<const char*, bool> { "SSL:Connection", true },
           std::pair<const char*, bool> { "tcp{client}", false },
           std::pair<const char*, bool> { "tcp{master}", false },
           std::pair<const char*, bool> { "tcp{server}", false } }) {
    get_table_field(L, LUA_REGISTRYINDEX, name);
    if (g_lua.type(L, -1) == LUA_TTABLE) wrap_socket_metatable(L, -1, is_tls);
    g_lua.settop(L, saved_top);
  }
}

int lua_fkl_socket_factory_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) return g_lua.error(L);
    g_lua.settop(L, nargs);
    return 0;
  }
  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && g_lua.getmetatable(L, nargs + 1) != 0) {
    bool is_tls = false;
    if (g_lua.topointer) {
      const std::uintptr_t metatable = lua_object_key(L, -1);
      get_table_field(L, LUA_REGISTRYINDEX, "SSL:Connection");
      is_tls = metatable != 0 && metatable == lua_object_key(L, -1);
      g_lua.settop(L, nargs + nres + 1);
    }
    wrap_socket_metatable(L, -1, is_tls);
    g_lua.settop(L, nargs + nres);
  }
  return nres;
}

void wrap_http_module_table(lua_State* L, int tbl_idx,
    std::unordered_set<std::uintptr_t>& visited, unsigned depth)
{
  if (!L || depth >= 4 || g_lua.type(L, tbl_idx) != LUA_TTABLE) return;
  if (tbl_idx < 0) tbl_idx = g_lua.gettop(L) + tbl_idx + 1;
  int saved_top = g_lua.gettop(L);
  const std::uintptr_t key = lua_object_key(L, tbl_idx);
  if (key == 0 || !visited.insert(key).second) return;

  for (const char* m : { "request", "post", "get", "put", "patch", "delete", "head", "options", "trace", "POST", "GET" }) {
    get_table_field(L, tbl_idx, m);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_fkl_http_fn_wrapper)) {
      bind_lua_function_field(L, tbl_idx, m, lua_fkl_http_fn_wrapper);
    }
    g_lua.settop(L, saved_top);
  }
  for (const char* f : { "tcp", "tcp4", "tcp6", "wrap", "create" }) {
    get_table_field(L, tbl_idx, f);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != lua_fkl_socket_factory_wrapper)) {
      bind_lua_function_field(L, tbl_idx, f, lua_fkl_socket_factory_wrapper);
    }
    g_lua.settop(L, saved_top);
  }
  for (const char* sub : { "https_socket", "http_socket", "http" }) {
    get_table_field(L, tbl_idx, sub);
    if (g_lua.type(L, -1) == LUA_TTABLE) wrap_http_module_table(L, -1, visited, depth + 1);
    g_lua.settop(L, saved_top);
  }
}

void wrap_lua_network_entry_points(lua_State* L, int table, std::string_view module)
{
  if (table < 0) table = g_lua.gettop(L) + table + 1;
  const int top = g_lua.gettop(L);
  auto patch = [&](int target, const char* name) {
    const int field_top = g_lua.gettop(L);
    get_table_field(L, target, name);
    if (g_lua.type(L, -1) != LUA_TFUNCTION) { g_lua.settop(L, field_top); return; }
    const int original = g_lua.gettop(L);

    std::vector<int> replacements;
    {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      const auto found = g_lua_field_bindings.find(L);
      if (found != g_lua_field_bindings.end()) {
        for (const auto& binding : found->second)
          if (binding.key == name) replacements.push_back(binding.replacement_ref);
      }
    }
    for (const int ref : replacements) {
      g_lua.rawgeti(L, LUA_REGISTRYINDEX, ref);
      const bool already_wrapped = g_lua.rawequal(L, original, -1);
      g_lua.settop(L, original);
      if (already_wrapped) { g_lua.settop(L, field_top); return; }
    }

    // A Lua wrapper lets the original function yield across coroutine boundaries.
    static constexpr char factory[] =
        "return function(check, original) return function(...) "
        "if check(...) then return nil, 'This request was blocked by FuckKeylogger.' end "
        "return original(...) end end";
    int status = LUA_ERRRUN;
    {
      const bool previous = g_in_lua_guard;
      g_in_lua_guard = true;
      if (g_lua.loadbufferx) status = g_lua.loadbufferx(L, factory, sizeof(factory) - 1, "=fkl_uri_wrapper", nullptr);
      else if (g_lua.loadbuffer) status = g_lua.loadbuffer(L, factory, sizeof(factory) - 1, "=fkl_uri_wrapper");
      g_in_lua_guard = previous;
    }
    if (status != LUA_OK || call_orig_pcall(L, 0, 1, 0) != LUA_OK) {
      g_lua.settop(L, field_top);
      fuckkeylogger::core::log_warn("Could not install Lua URL wrapper for %s.", name);
      return;
    }
    g_lua.pushcclosure(L, lua_fkl_uri_check, 0);
    g_lua.pushvalue(L, original);
    if (call_orig_pcall(L, 2, 1, 0) != LUA_OK) {
      g_lua.settop(L, field_top);
      fuckkeylogger::core::log_warn("Could not create Lua URL wrapper for %s.", name);
      return;
    }
    const int replacement = g_lua.gettop(L);
    bind_lua_field(L, target, name, nullptr, [&] { g_lua.pushvalue(L, replacement); });
    g_lua.settop(L, field_top);
  };
  if (module == "http.request") {
    patch(table, "new_from_uri");
    patch(table, "new_connect");
    get_table_field(L, table, "methods");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      const int methods = g_lua.gettop(L);
      patch(methods, "go");
    }
    g_lua.settop(L, top);
  } else if (module == "http.websocket") {
    patch(table, "new_from_uri");
  } else if (module == "ws" || module == "luaws") {
    patch(table, "connect");
  } else if (module == "luajit-request") {
    patch(table, "send");
  } else if (module == "lcurl" || module == "lcurl.safe" || module == "curl" || module == "curl.safe") {
    patch(table, "easy");
  }
}

int lua_fkl_require_wrapper(lua_State* L)
{
  int nargs = g_lua.gettop(L);
  std::string mod;
  if (nargs >= 1 && g_lua.type(L, 1) == LUA_TSTRING) {
    size_t len = 0;
    const char* s = g_lua.tolstring(L, 1, &len);
    if (s && len > 0) mod = fuckkeylogger::detail::to_lower_ascii(std::string_view(s, len));
  }

  g_lua.pushvalue(L, lua_upvalueindex(1));
  for (int i = 1; i <= nargs; ++i) g_lua.pushvalue(L, i);
  if (call_orig_pcall(L, nargs, LUA_MULTRET, 0) != LUA_OK) {
    if (g_lua.error) {
      std::string().swap(mod);
      return g_lua.error(L);
    }
    size_t elen = 0;
    const char* err = g_lua.tolstring(L, -1, &elen);
    std::string msg = err ? std::string(err, elen) : std::string("The required module could not be loaded.");
    g_lua.settop(L, nargs);
    g_lua.pushnil(L);
    g_lua.pushlstring(L, msg.data(), msg.size());
    return 2;
  }

  int nres = g_lua.gettop(L) - nargs;
  if (nres >= 1 && g_lua.type(L, nargs + 1) == LUA_TTABLE) {
    bool wrap = (mod.find("http") != std::string::npos || mod.find("requests") != std::string::npos
        || mod.find("ssl") != std::string::npos || mod.find("socket") != std::string::npos
        || mod.find("copas") != std::string::npos || mod.find("curl") != std::string::npos
        || mod.find("fetch") != std::string::npos || mod == "ws" || mod == "luaws"
        || mod == "luajit-request");
    if (!wrap) {
      int saved = g_lua.gettop(L);
      g_lua.getfield(L, nargs + 1, "request");
      bool has_req = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved);
      g_lua.getfield(L, nargs + 1, "post");
      bool has_post = (g_lua.type(L, -1) == LUA_TFUNCTION);
      g_lua.settop(L, saved);
      wrap = has_req || has_post;
    }
    if (wrap) {
      std::unordered_set<std::uintptr_t> visited;
      wrap_http_module_table(L, nargs + 1, visited, 0);
      wrap_lua_network_entry_points(L, nargs + 1, mod);
      patch_socket_metatables(L);
    }
  }
  return nres;
}

int push_lua_string_list(lua_State* L, const std::vector<std::string>& values)
{
  g_lua.createtable(L, 0, static_cast<int>(values.size()));
  const int table = g_lua.gettop(L);
  for (std::size_t i = 0; i < values.size(); ++i) {
    g_lua.pushinteger(L, static_cast<lua_Integer>(i + 1));
    g_lua.pushlstring(L, values[i].data(), values[i].size());
    g_lua.rawset(L, table);
  }
  return 1;
}

std::vector<std::string> read_lua_string_list(lua_State* L, int index)
{
  std::vector<std::string> values;
  if (!g_lua.rawgeti || g_lua.type(L, index) != LUA_TTABLE) return values;
  const int saved_top = g_lua.gettop(L);
  lua_stack_restore restore_stack(L, saved_top);
  for (int i = 1; i <= 4096; ++i) {
    g_lua.rawgeti(L, index, i);
    if (g_lua.type(L, -1) == LUA_TNIL) break;
    if (g_lua.type(L, -1) == LUA_TSTRING) {
      std::size_t length = 0;
      const char* value = g_lua.tolstring(L, -1, &length);
      if (value && length > 0) values.emplace_back(value, length);
    }
    g_lua.settop(L, saved_top);
  }
  return values;
}

int lua_fkl_api_is_enabled(lua_State* L)
{
  g_lua.pushboolean(L, fuckkeylogger::core::is_enabled());
  return 1;
}

int lua_fkl_api_set_enabled(lua_State* L)
{
  if (is_companion_script(L) && g_lua.gettop(L) > 0)
    fuckkeylogger::core::set_enabled(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_fkl_api_scan_scripts(lua_State* L)
{
  g_lua.pushboolean(L, fuckkeylogger::core::scan_scripts());
  return 1;
}

int lua_fkl_api_set_scan_scripts(lua_State* L)
{
  if (is_companion_script(L) && g_lua.gettop(L) > 0)
    fuckkeylogger::core::set_scan_scripts(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_fkl_api_auto_unload(lua_State* L)
{
  g_lua.pushboolean(L, fuckkeylogger::core::auto_unload());
  return 1;
}

int lua_fkl_api_set_auto_unload(lua_State* L)
{
  if (is_companion_script(L) && g_lua.gettop(L) > 0)
    fuckkeylogger::core::set_auto_unload(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_fkl_api_block_urls(lua_State* L)
{
  g_lua.pushboolean(L, fuckkeylogger::core::block_urls());
  return 1;
}

int lua_fkl_api_set_block_urls(lua_State* L)
{
  if (is_companion_script(L) && g_lua.gettop(L) > 0)
    fuckkeylogger::core::set_block_urls(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_fkl_api_monitor_native_network(lua_State* L)
{
  g_lua.pushboolean(L, fuckkeylogger::core::monitor_native_network());
  return 1;
}

int lua_fkl_api_set_monitor_native_network(lua_State* L)
{
  if (is_companion_script(L) && g_lua.gettop(L) > 0)
    fuckkeylogger::core::set_monitor_native_network(g_lua.toboolean(L, 1) != 0);
  return 0;
}

int lua_fkl_api_trusted_scripts(lua_State* L)
{
  return push_lua_string_list(L, fuckkeylogger::core::trusted_scripts());
}

int lua_fkl_api_set_trusted_scripts(lua_State* L)
{
  if (is_companion_script(L) && g_lua.gettop(L) > 0)
    fuckkeylogger::core::set_trusted_scripts(read_lua_string_list(L, 1));
  return 0;
}

int lua_fkl_api_trusted_domains(lua_State* L)
{
  return push_lua_string_list(L, fuckkeylogger::core::trusted_domains());
}

int lua_fkl_api_set_trusted_domains(lua_State* L)
{
  if (is_companion_script(L) && g_lua.gettop(L) > 0)
    fuckkeylogger::core::set_trusted_domains(read_lua_string_list(L, 1));
  return 0;
}

int lua_fkl_api_get_detected_url_count(lua_State* L)
{
  g_lua.pushinteger(L, static_cast<lua_Integer>(fuckkeylogger::core::detected_urls_count()));
  return 1;
}

void set_lua_api_function(lua_State* L, int table, const char* name, lua_CFunction function)
{
  bind_lua_function_field(L, table, name, function);
}

bool install_lua_api(lua_State* L)
{
  if (!L || !g_lua.createtable || !g_lua.pushstring || !g_lua.pushcclosure
      || !g_lua.pushinteger || !g_lua.rawset) return false;
  const int saved_top = g_lua.gettop(L);
  lua_stack_restore restore_stack(L, saved_top);
  if (g_lua.checkstack && !g_lua.checkstack(L, 3)) return false;

  get_table_field(L, LUA_GLOBALSINDEX, "fuck_keylogger");
  const bool reuse_table = g_lua.type(L, -1) == LUA_TTABLE;
  if (!reuse_table) {
    g_lua.settop(L, saved_top);
    g_lua.createtable(L, 0, 16);
  }
  const int table = g_lua.gettop(L);
  bind_lua_field(L, table, "version", nullptr, [&] { g_lua.pushinteger(L, 2); });
  set_lua_api_function(L, table, "is_enabled", lua_fkl_api_is_enabled);
  set_lua_api_function(L, table, "set_enabled", lua_fkl_api_set_enabled);
  set_lua_api_function(L, table, "scan_scripts", lua_fkl_api_scan_scripts);
  set_lua_api_function(L, table, "set_scan_scripts", lua_fkl_api_set_scan_scripts);
  set_lua_api_function(L, table, "auto_unload", lua_fkl_api_auto_unload);
  set_lua_api_function(L, table, "set_auto_unload", lua_fkl_api_set_auto_unload);
  set_lua_api_function(L, table, "block_urls", lua_fkl_api_block_urls);
  set_lua_api_function(L, table, "set_block_urls", lua_fkl_api_set_block_urls);
  set_lua_api_function(L, table, "monitor_native_network", lua_fkl_api_monitor_native_network);
  set_lua_api_function(L, table, "set_monitor_native_network", lua_fkl_api_set_monitor_native_network);
  set_lua_api_function(L, table, "trusted_scripts", lua_fkl_api_trusted_scripts);
  set_lua_api_function(L, table, "set_trusted_scripts", lua_fkl_api_set_trusted_scripts);
  set_lua_api_function(L, table, "trusted_domains", lua_fkl_api_trusted_domains);
  set_lua_api_function(L, table, "set_trusted_domains", lua_fkl_api_set_trusted_domains);
  set_lua_api_function(L, table, "detected_urls_count", lua_fkl_api_get_detected_url_count);
  bind_lua_field(L, LUA_GLOBALSINDEX, "fuck_keylogger", nullptr, [&] { g_lua.pushvalue(L, table); });
  g_lua.settop(L, saved_top);
  return true;
}

void install_lua_state_guards(lua_State* L, std::string_view label)
{
  if (!L || !has_lua_wrap_api() || g_in_lua_guard) return;
  lua_stack_restore restore_stack(L, g_lua.gettop(L));
  std::string state_label(label);
  if (std::string path = monetloader_script_path(L); !path.empty()) state_label = std::move(path);
  bool install_api = false;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    auto [it, inserted] = g_state_labels.try_emplace(L, state_label);
    if (!inserted && (it->second.empty() || it->second == "lua_state"
        || it->second.front() == '<'
        || (it->second.find('/') == std::string::npos && it->second.find('\\') == std::string::npos))
        && !state_label.empty()
        && (state_label.find('/') != std::string::npos || state_label.find('\\') != std::string::npos)) {
      it->second = state_label;
    }
    install_api = g_lua_api_states.insert(L).second;
  }
  if (install_api) {
    try {
      if (!install_lua_api(L)) {
        std::lock_guard<std::mutex> lock(g_states_mutex);
        g_lua_api_states.erase(L);
      }
    } catch (...) {
      std::lock_guard<std::mutex> lock(g_states_mutex);
      g_lua_api_states.erase(L);
      throw;
    }
  }
  if (!fuckkeylogger::core::is_enabled()) return;
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    if (!g_guarded_states.insert(L).second) return;
  }
  g_last_guarded_state.store(L, std::memory_order_release);
  lua_guard_install_scope install_scope(L);

  if (g_lua.checkstack && !g_lua.checkstack(L, 8)) return;
  int saved_top = g_lua.gettop(L);
  auto wrap_global = [&](const char* name, lua_CFunction fn) {
    get_table_field(L, LUA_GLOBALSINDEX, name);
    if (g_lua.type(L, -1) == LUA_TFUNCTION && (!g_lua.tocfunction || g_lua.tocfunction(L, -1) != fn)) {
      bind_lua_function_field(L, LUA_GLOBALSINDEX, name, fn);
    } else {
      g_lua.settop(L, saved_top);
    }
  };

  wrap_global("require", lua_fkl_require_wrapper);
  wrap_global("asyncHttpRequest", lua_fkl_http_fn_wrapper);
  wrap_global("downloadUrlToFile", lua_fkl_http_fn_wrapper);
  wrap_global("downloadUrl", lua_fkl_http_fn_wrapper);

  get_table_field(L, LUA_GLOBALSINDEX, "package");
  if (g_lua.type(L, -1) == LUA_TTABLE) {
    get_table_field(L, -1, "loaded");
    if (g_lua.type(L, -1) == LUA_TTABLE) {
      std::unordered_set<std::uintptr_t> visited;
      for (const char* mod : { "requests", "socket.http", "ssl.https", "copas", "copas.http", "http.request", "http.websocket", "ws", "luaws", "luajit-request", "lcurl", "lcurl.safe", "cURL", "cURL.safe", "socket", "socket.core", "ssl", "ssl.core" }) {
        g_lua.getfield(L, -1, mod);
        if (g_lua.type(L, -1) == LUA_TTABLE) {
          wrap_http_module_table(L, -1, visited, 0);
          wrap_lua_network_entry_points(L, -1, fuckkeylogger::detail::to_lower_ascii(mod));
        }
        g_lua.settop(L, saved_top + 2);
      }
    }
  }
  g_lua.settop(L, saved_top);
  patch_socket_metatables(L);

  g_lua.settop(L, saved_top);
  install_scope.commit();
  fuckkeylogger::core::log_info("Installed Lua wrappers for lua_State=%p (%.*s)",
      static_cast<void*>(L), static_cast<int>(state_label.size()), state_label.data());
}

struct lua_load_guard {
  lua_load_guard() { ++g_lua_load_depth; }
  ~lua_load_guard() { --g_lua_load_depth; }
  lua_load_guard(const lua_load_guard&) = delete;
  lua_load_guard& operator=(const lua_load_guard&) = delete;
};

void push_lua_input_error(lua_State* L)
{
  if (g_lua.pushstring) g_lua.pushstring(L, "FuckKeylogger could not read the full Lua input.");
}

void record_inspection(lua_State* L, std::string_view label, const fuckkeylogger::inspection_result& result)
{
  if (!result.flagged) return;
  std::string context(label);
  if (context.empty() || context.front() == '<' || context.front() == '=') context = lua_context_label(L);
  fuckkeylogger::core::log_warn("Script '%.*s' was flagged: %s",
      static_cast<int>(context.size()), context.data(), result.reason.c_str());
  fuckkeylogger::core::request_script_unload(context);
  for (const auto& url : result.urls) fuckkeylogger::core::record_detected_url(url, context, false);
}

bool should_install_lua_state_guards(std::string_view label, const fuckkeylogger::inspection_result& result)
{
  return fuckkeylogger::core::is_enabled()
      && !fuckkeylogger::core::is_lib_path(label)
      && !fuckkeylogger::core::is_chunk_trusted(label, result.sha256_hex);
}

void finish_lua_load(lua_State* L, std::string_view label, int status,
    const fuckkeylogger::inspection_result& result)
{
  if (status != LUA_OK || !should_install_lua_state_guards(label, result)) return;
  try {
    install_lua_state_guards(L, label);
  } catch (...) {
    fuckkeylogger::core::log_warn("Could not install Lua wrappers after loading '%.*s'.",
        static_cast<int>(label.size()), label.data());
  }
}

template <typename Invoke>
int load_reader_chunk(lua_State* L, lua_Reader reader, void* data, const char* chunkname, Invoke&& invoke)
{
  if (g_lua_load_depth != 0 || !reader) return invoke(reader, data);
  lua_load_guard guard;
  const std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  std::string raw;
  fuckkeylogger::inspection_result result;
  try {
    if (!fuckkeylogger::detail::drain_lua_reader(L, reader, data, raw)) {
      push_lua_input_error(L);
      return LUA_ERRMEM;
    }
    if (fuckkeylogger::core::is_enabled() && !fuckkeylogger::core::is_lib_path(label)) {
      result = fuckkeylogger::core::inspect_buffer(raw.data(), raw.size(), label);
      record_inspection(L, label, result);
    }
  } catch (...) {
    push_lua_input_error(L);
    return LUA_ERRMEM;
  }

  fuckkeylogger::detail::memory_lua_reader_context context { raw.data(), raw.size(), false };
  const int status = invoke(fuckkeylogger::detail::memory_lua_reader, &context);
  finish_lua_load(L, label, status, result);
  return status;
}

template <typename Invoke>
int load_buffer_chunk(lua_State* L, const char* buff, size_t size, const char* chunkname, Invoke&& invoke)
{
  if (g_lua_load_depth != 0) return invoke(buff, size);
  lua_load_guard guard;
  const std::string_view label = chunkname ? std::string_view(chunkname) : std::string_view("<buffer>");
  fuckkeylogger::inspection_result result;
  try {
    if (buff && fuckkeylogger::core::is_enabled() && !fuckkeylogger::core::is_lib_path(label)) {
      result = fuckkeylogger::core::inspect_buffer(buff, size, label);
      record_inspection(L, label, result);
    }
  } catch (...) {
    push_lua_input_error(L);
    return LUA_ERRMEM;
  }
  const int status = invoke(buff, size);
  finish_lua_load(L, label, status, result);
  return status;
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*, const char*)> o_lua_loadx;
int h_lua_loadx(lua_State* L, lua_Reader reader, void* data, const char* chunkname, const char* mode)
{
  return load_reader_chunk(L, reader, data, chunkname, [&](lua_Reader actual_reader, void* actual_data) {
    return o_lua_loadx(L, actual_reader, actual_data, chunkname, mode);
  });
}

monethook::hook<int(lua_State*, lua_Reader, void*, const char*)> o_lua_load;
int h_lua_load(lua_State* L, lua_Reader reader, void* data, const char* chunkname)
{
  return load_reader_chunk(L, reader, data, chunkname, [&](lua_Reader actual_reader, void* actual_data) {
    return o_lua_load(L, actual_reader, actual_data, chunkname);
  });
}

monethook::hook<int(lua_State*, const char*, size_t, const char*, const char*)> o_luaL_loadbufferx;
int h_luaL_loadbufferx(lua_State* L, const char* buff, size_t size, const char* name, const char* mode)
{
  return load_buffer_chunk(L, buff, size, name, [&](const char* actual_buff, size_t actual_size) {
    return o_luaL_loadbufferx(L, actual_buff, actual_size, name, mode);
  });
}

monethook::hook<int(lua_State*, const char*, size_t, const char*)> o_luaL_loadbuffer;
int h_luaL_loadbuffer(lua_State* L, const char* buff, size_t size, const char* name)
{
  return load_buffer_chunk(L, buff, size, name, [&](const char* actual_buff, size_t actual_size) {
    return o_luaL_loadbuffer(L, actual_buff, actual_size, name);
  });
}

template <typename InspectFile, typename Invoke>
int load_file_chunk(lua_State* L, const char* filename, InspectFile&& inspect_file, Invoke&& invoke)
{
  if (g_lua_load_depth != 0 || !filename) return invoke();
  lua_load_guard guard;
  fuckkeylogger::inspection_result result;
  try {
    if (fuckkeylogger::core::is_enabled() && !fuckkeylogger::core::is_lib_path(filename)) {
      result = inspect_file();
      record_inspection(L, filename, result);
    }
  } catch (...) {
    fuckkeylogger::core::log_warn("Could not inspect Lua file '%s'. It will load without being scanned.", filename);
  }
  const int status = invoke();
  finish_lua_load(L, filename, status, result);
  return status;
}

monethook::hook<int(lua_State*, const char*, const char*)> o_luaL_loadfilex;
int h_luaL_loadfilex(lua_State* L, const char* filename, const char* mode)
{
  return load_file_chunk(L, filename, [&] { return fuckkeylogger::core::inspect_file(filename); },
      [&] { return o_luaL_loadfilex(L, filename, mode); });
}

monethook::hook<int(lua_State*, const char*)> o_luaL_loadfile;
int h_luaL_loadfile(lua_State* L, const char* filename)
{
  return load_file_chunk(L, filename, [&] { return fuckkeylogger::core::inspect_file(filename); },
      [&] { return o_luaL_loadfile(L, filename); });
}

monethook::hook<int(lua_State*, int, int, int)> o_lua_pcall;
int call_orig_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  if (o_lua_pcall.applied()) return o_lua_pcall(L, nargs, nresults, errfunc);
  return g_lua.pcall ? g_lua.pcall(L, nargs, nresults, errfunc) : LUA_ERRRUN;
}

constexpr auto kNativeUnloadRetryInterval = std::chrono::milliseconds(250);
constexpr auto kNativeUnloadRetryWindow = std::chrono::seconds(15);
constexpr auto kNativeUnloadDuplicateWindow = std::chrono::seconds(30);
constexpr std::size_t kMaxNativeUnloadRequests = 128;
constexpr std::uint32_t kNativeUnloadSuccessColor = 0xFF6B6B;
constexpr std::uint32_t kNativeUnloadFailureColor = 0xF1C40F;

struct pending_native_unload {
  std::string path;
  std::chrono::steady_clock::time_point first_seen;
  std::chrono::steady_clock::time_point next_attempt;
};

std::mutex g_native_unload_mutex;
std::deque<pending_native_unload> g_pending_native_unloads;
std::unordered_set<std::string> g_pending_native_unload_paths;
std::unordered_map<std::string, std::chrono::steady_clock::time_point> g_recently_unloaded_paths;
#ifdef _WIN32
using fkl_thread_id = unsigned long;
inline fkl_thread_id current_thread_id() noexcept { return GetCurrentThreadId(); }
#else
using fkl_thread_id = pid_t;
inline fkl_thread_id current_thread_id() noexcept { return gettid(); }
#endif

std::atomic<fkl_thread_id> g_companion_thread_id { 0 };
thread_local unsigned g_lua_execution_depth = 0;
thread_local bool g_in_native_unload = false;

class lua_execution_depth_guard {
 public:
  lua_execution_depth_guard() { ++g_lua_execution_depth; }
  ~lua_execution_depth_guard() { --g_lua_execution_depth; }

  lua_execution_depth_guard(const lua_execution_depth_guard&) = delete;
  lua_execution_depth_guard& operator=(const lua_execution_depth_guard&) = delete;
};

class native_unload_guard {
 public:
  native_unload_guard() : previous_(g_in_native_unload) { g_in_native_unload = true; }
  ~native_unload_guard() { g_in_native_unload = previous_; }

  native_unload_guard(const native_unload_guard&) = delete;
  native_unload_guard& operator=(const native_unload_guard&) = delete;

 private:
  bool previous_;
};

// MonetLoader/MoonLoader script operations belong to the companion state and its owning thread.
bool can_process_native_unloads(lua_State* L)
{
  if (!L || g_in_native_unload || g_in_lua_guard || g_lua_execution_depth != 0) return false;
  const fkl_thread_id thread_id = current_thread_id();
  fkl_thread_id expected = g_companion_thread_id.load(std::memory_order_acquire);
  if (expected != 0 && expected != thread_id) return false;
  const std::string path = monetloader_script_path(L);
  if (!is_companion_path(path)) return false;
  expected = 0;
  if (!g_companion_thread_id.compare_exchange_strong(expected, thread_id, std::memory_order_acq_rel)) {
    return expected == thread_id;
  }
  return true;
}

std::string lua_error_string(lua_State* L)
{
  std::size_t length = 0;
  const char* text = g_lua.tolstring(L, -1, &length);
  return text ? std::string(text, length) : std::string("unknown Lua error");
}

void read_script_info_string(lua_State* L, int info_index, const char* field, std::string& value)
{
  const int saved_top = g_lua.gettop(L);
  g_lua.getfield(L, info_index, field);
  std::size_t length = 0;
  const char* text = g_lua.type(L, -1) == LUA_TSTRING ? g_lua.tolstring(L, -1, &length) : nullptr;
  value = text ? std::string(text, length) : std::string {};
  g_lua.settop(L, saved_top);
}

bool read_script_info_dead(lua_State* L, int info_index)
{
  const int saved_top = g_lua.gettop(L);
  g_lua.getfield(L, info_index, "dead");
  const bool dead = g_lua.type(L, -1) == LUA_TBOOLEAN && g_lua.toboolean(L, -1) != 0;
  g_lua.settop(L, saved_top);
  return dead;
}

enum class native_unload_outcome_kind {
  retry,
  unloaded,
  unload_failed,
  ambiguous,
};

enum class native_unload_retry_reason {
  not_loaded,
  list_failed,
};

struct native_unload_outcome {
  native_unload_outcome_kind kind = native_unload_outcome_kind::retry;
  native_unload_retry_reason retry_reason = native_unload_retry_reason::not_loaded;
  std::string target_path;
  std::string target_name;
  std::string error;
};

bool script_paths_equal(std::string_view left, std::string_view right) noexcept
{
#ifdef _WIN32
  return fuckkeylogger::detail::ascii_case_insensitive_equal(left, right);
#else
  return left == right;
#endif
}

bool is_absolute_normalized_path(std::string_view path) noexcept
{
  if (path.empty()) return false;
  if (path.front() == '/') return true;
#ifdef _WIN32
  return path.size() >= 3 && path[1] == ':' && path[2] == '/';
#else
  return false;
#endif
}

native_unload_outcome try_native_unload(lua_State* L, std::string_view requested_path)
{
  native_unload_outcome outcome;
  if (!has_lua_wrap_api()) {
    outcome.retry_reason = native_unload_retry_reason::list_failed;
    outcome.error = "the Lua API is unavailable";
    return outcome;
  }

  const int saved_top = g_lua.gettop(L);
  lua_stack_restore restore_stack(L, saved_top);
  if (g_lua.checkstack && !g_lua.checkstack(L, 8)) {
    outcome.retry_reason = native_unload_retry_reason::list_failed;
    outcome.error = "the Lua stack could not be expanded";
    return outcome;
  }

  get_table_field(L, LUA_GLOBALSINDEX, "script");
  if (g_lua.type(L, -1) != LUA_TTABLE && g_lua.type(L, -1) != LUA_TUSERDATA) {
    outcome.retry_reason = native_unload_retry_reason::list_failed;
    outcome.error = "the script API is unavailable";
    return outcome;
  }
  get_table_field(L, -1, "list");
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    outcome.retry_reason = native_unload_retry_reason::list_failed;
    outcome.error = "script.list is unavailable";
    return outcome;
  }
  if (call_orig_pcall(L, 0, 1, 0) != LUA_OK) {
    outcome.retry_reason = native_unload_retry_reason::list_failed;
    outcome.error = lua_error_string(L);
    return outcome;
  }
  if (g_lua.type(L, -1) != LUA_TTABLE) {
    outcome.retry_reason = native_unload_retry_reason::list_failed;
    outcome.error = "script.list did not return a table";
    return outcome;
  }

  const int list_index = g_lua.gettop(L);
  const bool requested_absolute = is_absolute_normalized_path(requested_path);
  const std::string requested_suffix = "/" + std::string(requested_path);
  int exact_slot = 0;
  int fallback_slot = 0;
  std::size_t fallback_count = 0;
  for (int slot = 1; slot <= 4096; ++slot) {
    g_lua.rawgeti(L, list_index, slot);
    if (g_lua.type(L, -1) == LUA_TNIL) {
      g_lua.settop(L, list_index);
      break;
    }
    const int info_index = g_lua.gettop(L);
    std::string loaded_path;
    std::string loaded_name;
    if ((g_lua.type(L, info_index) == LUA_TTABLE || g_lua.type(L, info_index) == LUA_TUSERDATA)
        && !read_script_info_dead(L, info_index)) {
      read_script_info_string(L, info_index, "path", loaded_path);
      read_script_info_string(L, info_index, "name", loaded_name);
      if (!loaded_path.empty() && !is_companion_path(loaded_path)) {
        const std::string normalized = fuckkeylogger::detail::normalize_script_path(loaded_path);
        if (script_paths_equal(normalized, requested_path)) {
          exact_slot = slot;
          outcome.target_path = std::move(normalized);
          outcome.target_name = loaded_name.empty() ? outcome.target_path : std::move(loaded_name);
        } else if (!requested_absolute && !requested_path.empty() && normalized.size() > requested_suffix.size()
            && script_paths_equal(
                std::string_view(normalized).substr(normalized.size() - requested_suffix.size()),
                requested_suffix)) {
          if (fallback_count == 0) {
            fallback_slot = slot;
            outcome.target_path = std::move(normalized);
            outcome.target_name = loaded_name.empty() ? outcome.target_path : std::move(loaded_name);
          }
          ++fallback_count;
        }
      }
    }
    g_lua.settop(L, list_index);
    if (exact_slot != 0) break;
  }

  if (exact_slot == 0 && fallback_count > 1) {
    outcome.kind = native_unload_outcome_kind::ambiguous;
    return outcome;
  }
  const int target_slot = exact_slot != 0 ? exact_slot : fallback_slot;
  if (target_slot == 0) return outcome;

  g_lua.rawgeti(L, list_index, target_slot);
  const int target_index = g_lua.gettop(L);
  g_lua.getfield(L, target_index, "unload");
  if (g_lua.type(L, -1) != LUA_TFUNCTION) {
    outcome.kind = native_unload_outcome_kind::unload_failed;
    outcome.error = "the unload method is unavailable";
    return outcome;
  }
  g_lua.pushvalue(L, target_index);
  if (call_orig_pcall(L, 1, 0, 0) != LUA_OK) {
    outcome.kind = native_unload_outcome_kind::unload_failed;
    outcome.error = lua_error_string(L);
    return outcome;
  }
  outcome.kind = native_unload_outcome_kind::unloaded;
  return outcome;
}

void erase_pending_native_unload_locked(std::size_t index)
{
  g_pending_native_unload_paths.erase(g_pending_native_unloads[index].path);
  g_pending_native_unloads.erase(g_pending_native_unloads.begin() + static_cast<std::ptrdiff_t>(index));
}

std::string requested_unload_name(std::string_view path)
{
  std::string name = fuckkeylogger::detail::path_to_utf8(
      fuckkeylogger::detail::utf8_to_path(path).filename());
  return name.empty() ? std::string(path) : name;
}

void process_pending_script_unloads(lua_State* L)
{
  if (!can_process_native_unloads(L)) return;
  native_unload_guard unload_guard;
  try {
    std::lock_guard<std::mutex> lock(g_native_unload_mutex);
    const auto now = std::chrono::steady_clock::now();
    if (!fuckkeylogger::core::is_enabled() || !fuckkeylogger::core::auto_unload()) {
      g_pending_native_unloads.clear();
      g_pending_native_unload_paths.clear();
      while (!fuckkeylogger::core::take_script_unload_request().empty()) {}
      return;
    }

    for (auto it = g_recently_unloaded_paths.begin(); it != g_recently_unloaded_paths.end();) {
      if (now - it->second >= kNativeUnloadDuplicateWindow) it = g_recently_unloaded_paths.erase(it);
      else ++it;
    }

    while (true) {
      std::string path = fuckkeylogger::core::take_script_unload_request();
      if (path.empty()) break;
      if (g_recently_unloaded_paths.find(path) != g_recently_unloaded_paths.end()
          || g_pending_native_unload_paths.find(path) != g_pending_native_unload_paths.end()
          || g_pending_native_unloads.size() >= kMaxNativeUnloadRequests) {
        continue;
      }
      g_pending_native_unloads.push_back({ std::move(path), now, now });
      g_pending_native_unload_paths.insert(g_pending_native_unloads.back().path);
    }

    for (std::size_t index = 0; index < g_pending_native_unloads.size();) {
      pending_native_unload& request = g_pending_native_unloads[index];
      if (g_recently_unloaded_paths.find(request.path) != g_recently_unloaded_paths.end()) {
        erase_pending_native_unload_locked(index);
        continue;
      }
      if (now < request.next_attempt) {
        ++index;
        continue;
      }

      native_unload_outcome outcome;
      try {
        outcome = try_native_unload(L, request.path);
      } catch (const std::exception& error) {
        outcome.retry_reason = native_unload_retry_reason::list_failed;
        outcome.error = error.what();
      } catch (...) {
        outcome.retry_reason = native_unload_retry_reason::list_failed;
        outcome.error = "unexpected native error";
      }

      if (outcome.kind == native_unload_outcome_kind::retry
          && now - request.first_seen < kNativeUnloadRetryWindow) {
        request.next_attempt = now + kNativeUnloadRetryInterval;
        ++index;
        continue;
      }

      const std::string requested_name = requested_unload_name(request.path);
      if (outcome.kind == native_unload_outcome_kind::unloaded) {
        g_recently_unloaded_paths[request.path] = now;
        g_recently_unloaded_paths[outcome.target_path] = now;
        fuckkeylogger::core::samp_add_chat_message(
            "Unloaded '" + outcome.target_name + "' after a URL alert.", kNativeUnloadSuccessColor);
        fuckkeylogger::core::log_info("Unloaded script '%s' after a URL alert.", outcome.target_path.c_str());
      } else if (outcome.kind == native_unload_outcome_kind::unload_failed) {
        fuckkeylogger::core::samp_add_chat_message(
            "Could not unload '" + outcome.target_name + "'. It will stay loaded.", kNativeUnloadFailureColor);
        fuckkeylogger::core::log_warn("Could not unload script '%s': %s", outcome.target_path.c_str(), outcome.error.c_str());
      } else if (outcome.kind == native_unload_outcome_kind::ambiguous) {
        fuckkeylogger::core::samp_add_chat_message(
            "Could not unload '" + requested_name + "': more than one loaded script matches.", kNativeUnloadFailureColor);
        fuckkeylogger::core::log_warn("Could not unload script '%s': more than one loaded script matches.", request.path.c_str());
      } else if (outcome.retry_reason == native_unload_retry_reason::list_failed) {
        fuckkeylogger::core::samp_add_chat_message(
            "Could not unload '" + requested_name + "': loaded scripts could not be listed.", kNativeUnloadFailureColor);
        fuckkeylogger::core::log_warn("Could not unload script '%s': loaded scripts could not be listed: %s",
            request.path.c_str(), outcome.error.c_str());
      } else {
        fuckkeylogger::core::samp_add_chat_message(
            "Could not unload '" + requested_name + "': it is not loaded.", kNativeUnloadFailureColor);
        fuckkeylogger::core::log_warn("Could not unload script '%s': it is not loaded.", request.path.c_str());
      }
      erase_pending_native_unload_locked(index);
    }
  } catch (const std::exception& error) {
    fuckkeylogger::core::log_warn("Native automatic unload failed: %s", error.what());
  } catch (...) {
    fuckkeylogger::core::log_warn("Native automatic unload failed after an unexpected error.");
  }
}

void ensure_lua_state_guards(lua_State* L, const char* fallback, int nargs = 0)
{
  if (g_in_lua_guard || !L || L == g_last_guarded_state.load(std::memory_order_relaxed)) return;
  try {
    const std::string label = nargs > 0 ? pending_lua_call_context(L, nargs, fallback) : std::string(fallback);
    install_lua_state_guards(L, label);
  } catch (...) {
    fuckkeylogger::core::log_warn("Could not install Lua wrappers for the new Lua state.");
  }
}

int h_lua_pcall(lua_State* L, int nargs, int nresults, int errfunc)
{
  if (g_in_native_unload) return o_lua_pcall(L, nargs, nresults, errfunc);
  ensure_lua_state_guards(L, "lua_pcall", nargs);
  const bool outer_call = g_lua_execution_depth == 0;
  int status = LUA_ERRRUN;
  {
    lua_execution_depth_guard depth_guard;
    status = o_lua_pcall(L, nargs, nresults, errfunc);
  }
  if (outer_call) process_pending_script_unloads(L);
  flush_samp_chat_messages(L);
  return status;
}

monethook::hook<int(lua_State*, int)> o_lua_resume;
int h_lua_resume(lua_State* L, int narg)
{
  if (g_in_native_unload) return o_lua_resume(L, narg);
  ensure_lua_state_guards(L, "lua_resume");
  const bool outer_call = g_lua_execution_depth == 0;
  int status = LUA_ERRRUN;
  {
    lua_execution_depth_guard depth_guard;
    status = o_lua_resume(L, narg);
  }
  if (outer_call) process_pending_script_unloads(L);
  flush_samp_chat_messages(L);
  return status;
}

monethook::hook<void(lua_State*, int, int)> o_lua_call;
void h_lua_call(lua_State* L, int nargs, int nresults)
{
  if (g_in_native_unload) {
    o_lua_call(L, nargs, nresults);
    return;
  }
  ensure_lua_state_guards(L, "lua_call", nargs);
  const bool outer_call = g_lua_execution_depth == 0;
  bool returned = false;
  {
    lua_execution_depth_guard depth_guard;
    o_lua_call(L, nargs, nresults);
    returned = true;
  }
  if (outer_call && returned) process_pending_script_unloads(L);
  flush_samp_chat_messages(L);
}

monethook::hook<void(lua_State*)> o_lua_close;
void h_lua_close(lua_State* L)
{
  if (g_last_guarded_state.load(std::memory_order_relaxed) == L) g_last_guarded_state.store(nullptr, std::memory_order_relaxed);
  if (!restore_lua_state_wrappers(L)) {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_lua_field_bindings.erase(L);
  }
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_state_labels.erase(L);
    g_lua_api_states.erase(L);
    g_guarded_states.erase(L);
  }
  o_lua_close(L);
}

struct loaded_module_handle {
#ifdef _WIN32
  HMODULE handle = nullptr;
#else
  void* handle = nullptr;
#endif

  explicit operator bool() const noexcept { return handle != nullptr; }
};

loaded_module_handle open_loaded_module(const std::string& path)
{
#ifdef _WIN32
  return { GetModuleHandleW(fuckkeylogger::detail::utf8_to_path(path).c_str()) };
#else
  return { dlopen(path.c_str(), RTLD_LAZY | RTLD_NOLOAD) };
#endif
}

void close_loaded_module(loaded_module_handle mod)
{
#ifdef _WIN32
  (void)mod;
#else
  if (mod.handle) dlclose(mod.handle);
#endif
}

void* resolve_module_symbol(loaded_module_handle mod, const char* name)
{
  if (!mod.handle || !name) return nullptr;
#ifdef _WIN32
  return reinterpret_cast<void*>(GetProcAddress(mod.handle, name));
#else
  return dlsym(mod.handle, name);
#endif
}

bool is_system_library_path(std::string_view entry)
{
#ifdef _WIN32
  std::string norm = fuckkeylogger::detail::to_lower_ascii(entry);
  std::replace(norm.begin(), norm.end(), '\\', '/');
  if (norm.find("/windows/system32/") != std::string::npos
      || norm.find("/windows/syswow64/") != std::string::npos
      || norm.find("/windows/winsxs/") != std::string::npos) {
    return true;
  }
  return !fuckkeylogger::detail::ends_with_ascii_case_insensitive(norm, ".dll")
      && !fuckkeylogger::detail::ends_with_ascii_case_insensitive(norm, ".asi");
#else
  return fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "/system/")
      || fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "/vendor/")
      || fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "/apex/")
      || !fuckkeylogger::detail::contains_ascii_case_insensitive(entry, ".so");
#endif
}

bool try_hook_luajit()
{
  if (g_luajit_hooked.load(std::memory_order_acquire)) return false;

  monethook::library_map::snapshot();
  const auto library_paths = monethook::library_map::snapshot_copy();
  std::vector<std::pair<std::string, int>> libraries;
  libraries.reserve(library_paths.size());
  for (const auto& path : library_paths) {
    int rank = 3;
    if (fuckkeylogger::detail::contains_ascii_case_insensitive(path, "monetloader")
        || fuckkeylogger::detail::contains_ascii_case_insensitive(path, "moonloader")) rank = 0;
    else if (fuckkeylogger::detail::contains_ascii_case_insensitive(path, "lua51")
        || fuckkeylogger::detail::contains_ascii_case_insensitive(path, "lua5.1")
        || fuckkeylogger::detail::contains_ascii_case_insensitive(path, "luajit")
        || fuckkeylogger::detail::contains_ascii_case_insensitive(path, "liblua")) rank = 1;
    else if (fuckkeylogger::detail::contains_ascii_case_insensitive(path, "libmp")) rank = 2;
    libraries.emplace_back(path, rank);
  }
  std::stable_sort(libraries.begin(), libraries.end(), [](const auto& left, const auto& right) {
    return left.second < right.second;
  });
  for (int pass = 0; pass < 2; ++pass) {
    for (const auto& ranked_library : libraries) {
      const std::string& entry = ranked_library.first;
      if (fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "fuckkeylogger")) continue;
      if (pass == 0) {
        if (ranked_library.second >= 3) continue;
      } else {
        if (is_system_library_path(entry)) continue;
      }

      loaded_module_handle h = open_loaded_module(entry);
      if (!h) continue;

      g_lua.loadx = reinterpret_cast<decltype(g_lua.loadx)>(resolve_module_symbol(h, "lua_loadx"));
      g_lua.load = reinterpret_cast<decltype(g_lua.load)>(resolve_module_symbol(h, "lua_load"));
      g_lua.loadbufferx = reinterpret_cast<decltype(g_lua.loadbufferx)>(resolve_module_symbol(h, "luaL_loadbufferx"));
      g_lua.loadbuffer = reinterpret_cast<decltype(g_lua.loadbuffer)>(resolve_module_symbol(h, "luaL_loadbuffer"));
      g_lua.loadfilex = reinterpret_cast<decltype(g_lua.loadfilex)>(resolve_module_symbol(h, "luaL_loadfilex"));
      g_lua.loadfile = reinterpret_cast<decltype(g_lua.loadfile)>(resolve_module_symbol(h, "luaL_loadfile"));
      g_lua.pcall = reinterpret_cast<decltype(g_lua.pcall)>(resolve_module_symbol(h, "lua_pcall"));
      g_lua.resume = reinterpret_cast<decltype(g_lua.resume)>(resolve_module_symbol(h, "lua_resume"));
      g_lua.call = reinterpret_cast<decltype(g_lua.call)>(resolve_module_symbol(h, "lua_call"));

      g_lua.close = reinterpret_cast<decltype(g_lua.close)>(resolve_module_symbol(h, "lua_close"));
      g_lua.gettop = reinterpret_cast<decltype(g_lua.gettop)>(resolve_module_symbol(h, "lua_gettop"));
      g_lua.settop = reinterpret_cast<decltype(g_lua.settop)>(resolve_module_symbol(h, "lua_settop"));
      g_lua.checkstack = reinterpret_cast<decltype(g_lua.checkstack)>(resolve_module_symbol(h, "lua_checkstack"));
      g_lua.type = reinterpret_cast<decltype(g_lua.type)>(resolve_module_symbol(h, "lua_type"));
      g_lua.next = reinterpret_cast<decltype(g_lua.next)>(resolve_module_symbol(h, "lua_next"));
      g_lua.getstack = reinterpret_cast<decltype(g_lua.getstack)>(resolve_module_symbol(h, "lua_getstack"));
      g_lua.getinfo = reinterpret_cast<decltype(g_lua.getinfo)>(resolve_module_symbol(h, "lua_getinfo"));
      g_lua.tolstring = reinterpret_cast<decltype(g_lua.tolstring)>(resolve_module_symbol(h, "lua_tolstring"));
      g_lua.toboolean = reinterpret_cast<decltype(g_lua.toboolean)>(resolve_module_symbol(h, "lua_toboolean"));
      g_lua.tocfunction = reinterpret_cast<decltype(g_lua.tocfunction)>(resolve_module_symbol(h, "lua_tocfunction"));
      g_lua.topointer = reinterpret_cast<decltype(g_lua.topointer)>(resolve_module_symbol(h, "lua_topointer"));
      g_lua.pushnil = reinterpret_cast<decltype(g_lua.pushnil)>(resolve_module_symbol(h, "lua_pushnil"));
      g_lua.pushboolean = reinterpret_cast<decltype(g_lua.pushboolean)>(resolve_module_symbol(h, "lua_pushboolean"));
      g_lua.pushinteger = reinterpret_cast<decltype(g_lua.pushinteger)>(resolve_module_symbol(h, "lua_pushinteger"));
      g_lua.pushlstring = reinterpret_cast<decltype(g_lua.pushlstring)>(resolve_module_symbol(h, "lua_pushlstring"));
      g_lua.pushstring = reinterpret_cast<decltype(g_lua.pushstring)>(resolve_module_symbol(h, "lua_pushstring"));
      g_lua.pushvalue = reinterpret_cast<decltype(g_lua.pushvalue)>(resolve_module_symbol(h, "lua_pushvalue"));
      g_lua.pushcclosure = reinterpret_cast<decltype(g_lua.pushcclosure)>(resolve_module_symbol(h, "lua_pushcclosure"));
      g_lua.getfield = reinterpret_cast<decltype(g_lua.getfield)>(resolve_module_symbol(h, "lua_getfield"));
      g_lua.rawget = reinterpret_cast<decltype(g_lua.rawget)>(resolve_module_symbol(h, "lua_rawget"));
      g_lua.rawgeti = reinterpret_cast<decltype(g_lua.rawgeti)>(resolve_module_symbol(h, "lua_rawgeti"));
      g_lua.rawset = reinterpret_cast<decltype(g_lua.rawset)>(resolve_module_symbol(h, "lua_rawset"));
      g_lua.rawequal = reinterpret_cast<decltype(g_lua.rawequal)>(resolve_module_symbol(h, "lua_rawequal"));
      g_lua.ref = reinterpret_cast<decltype(g_lua.ref)>(resolve_module_symbol(h, "luaL_ref"));
      g_lua.unref = reinterpret_cast<decltype(g_lua.unref)>(resolve_module_symbol(h, "luaL_unref"));
      g_lua.createtable = reinterpret_cast<decltype(g_lua.createtable)>(resolve_module_symbol(h, "lua_createtable"));
      g_lua.getmetatable = reinterpret_cast<decltype(g_lua.getmetatable)>(resolve_module_symbol(h, "lua_getmetatable"));
      g_lua.error = reinterpret_cast<decltype(g_lua.error)>(resolve_module_symbol(h, "lua_error"));

      if (!has_lua_wrap_api() || !has_lua_loader_api()) {
        close_loaded_module(h);
        continue;
      }

      bool any_load_hooked = false, any_hooked = false;
      if (g_lua.loadx) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadx);
        o_lua_loadx = { addr, h_lua_loadx };
        if (mark_address_and_apply(addr, o_lua_loadx)) any_load_hooked = any_hooked = true;
      }
      if (g_lua.load) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.load);
        o_lua_load = { addr, h_lua_load };
        if (mark_address_and_apply(addr, o_lua_load)) any_load_hooked = any_hooked = true;
      }
      if (!any_load_hooked) {
        bool buffer_hooked = false;
        if (g_lua.loadbufferx) {
          const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadbufferx);
          o_luaL_loadbufferx = { addr, h_luaL_loadbufferx };
          buffer_hooked = mark_address_and_apply(addr, o_luaL_loadbufferx);
          if (buffer_hooked) any_hooked = true;
        }
        if (!buffer_hooked && g_lua.loadbuffer) {
          const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadbuffer);
          o_luaL_loadbuffer = { addr, h_luaL_loadbuffer };
          if (mark_address_and_apply(addr, o_luaL_loadbuffer)) any_hooked = true;
        }
      }
      if (g_lua.loadfilex) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadfilex);
        o_luaL_loadfilex = { addr, h_luaL_loadfilex };
        if (mark_address_and_apply(addr, o_luaL_loadfilex)) any_hooked = true;
      }
      if (g_lua.loadfile && !o_luaL_loadfilex.applied()) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.loadfile);
        o_luaL_loadfile = { addr, h_luaL_loadfile };
        if (mark_address_and_apply(addr, o_luaL_loadfile)) any_hooked = true;
      }

      if (g_lua.pcall) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.pcall);
        o_lua_pcall = { addr, h_lua_pcall };
        if (mark_address_and_apply(addr, o_lua_pcall)) any_hooked = true;
      }
      if (g_lua.resume) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.resume);
        o_lua_resume = { addr, h_lua_resume };
        if (mark_address_and_apply(addr, o_lua_resume)) any_hooked = true;
      }
      if (g_lua.call) {
        const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.call);
        o_lua_call = { addr, h_lua_call };
        if (mark_address_and_apply(addr, o_lua_call)) any_hooked = true;
      }
      if (any_hooked) {
        if (g_lua.close) {
          const auto addr = reinterpret_cast<std::uintptr_t>(g_lua.close);
          o_lua_close = { addr, h_lua_close };
          mark_address_and_apply(addr, o_lua_close);
        }
        g_luajit_hooked.store(true, std::memory_order_release);
        fuckkeylogger::core::log_info("Installed Lua hooks in '%s' (loadx=%p, load=%p, pcall=%p, resume=%p, call=%p)",
            entry.c_str(), reinterpret_cast<void*>(g_lua.loadx),
            reinterpret_cast<void*>(g_lua.load), reinterpret_cast<void*>(g_lua.pcall),
            reinterpret_cast<void*>(g_lua.resume), reinterpret_cast<void*>(g_lua.call));
        close_loaded_module(h);
        return true;
      }
      close_loaded_module(h);
    }
  }
  return false;
}


template <std::size_t Slot>
struct ssl_slots {
  static inline monethook::hook<int(void*, const void*, int)> o_write {};
  static inline monethook::hook<int(void*, const void*, size_t, size_t*)> o_write_ex {};
  static inline monethook::hook<long(void*, int, long, void*)> o_ctrl {};
  static inline monethook::hook<int(void*, const char*)> o_sni {};
  static inline monethook::hook<void(void*)> o_free {};

  static int h_write(void* ssl, const void* buf, int num)
  {
    if (num > 0 && fuckkeylogger::core::monitor_native_network()
        && inspect_connection_http_buffer(reinterpret_cast<std::uintptr_t>(ssl), buf,
            static_cast<std::size_t>(num), { true, "runtime_tls", "SSL_write" })) {
      errno = EACCES;
      return -1;
    }
    return o_write(ssl, buf, num);
  }
  static int h_write_ex(void* ssl, const void* buf, size_t num, size_t* written)
  {
    if (num > 0 && fuckkeylogger::core::monitor_native_network()
        && inspect_connection_http_buffer(reinterpret_cast<std::uintptr_t>(ssl), buf,
            num, { true, "runtime_tls", "SSL_write_ex" })) {
      // The hook cannot set OpenSSL's internal error state for SSL_get_error.
      if (written) *written = 0;
      errno = EACCES;
      return 0;
    }
    return o_write_ex(ssl, buf, num, written);
  }
  static long h_ctrl(void* ssl, int cmd, long larg, void* parg)
  {
    if (cmd == 55 && larg == 0 && parg != nullptr) {
      fuckkeylogger::hooks::detail::set_connection_host(reinterpret_cast<std::uintptr_t>(ssl), static_cast<const char*>(parg));
    }
    return o_ctrl(ssl, cmd, larg, parg);
  }
  static int h_sni(void* ssl, const char* host)
  {
    if (host) fuckkeylogger::hooks::detail::set_connection_host(reinterpret_cast<std::uintptr_t>(ssl), host);
    return o_sni(ssl, host);
  }
  static void h_free(void* ssl)
  {
    fuckkeylogger::hooks::detail::clear_connection_state(reinterpret_cast<std::uintptr_t>(ssl));
    o_free(ssl);
  }
};

std::atomic<std::size_t> g_ssl_w_idx { 0 }, g_ssl_w_ex_idx { 0 }, g_ssl_c_idx { 0 }, g_ssl_s_idx { 0 }, g_ssl_f_idx { 0 };
std::mutex g_ssl_hook_mutex;

#ifndef _WIN32
monethook::hook<ssize_t(int, const void*, size_t, int)> o_send;
ssize_t h_send(int fd, const void* buf, size_t len, int flags)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  if (fuckkeylogger::core::monitor_native_network()
      && inspect_connection_http_buffer(key, buf, len, { false, "runtime_http", "send" })) {
    errno = EACCES;
    return -1;
  }
  return o_send(fd, buf, len, flags);
}

monethook::hook<ssize_t(int, const void*, size_t, int, const struct sockaddr*, socklen_t)> o_sendto;
ssize_t h_sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* dest, socklen_t alen)
{
  std::uintptr_t key = (fd >= 0) ? (static_cast<std::uintptr_t>(fd) + 1u) : 0;
  if (fuckkeylogger::core::monitor_native_network()
      && inspect_connection_http_buffer(key, buf, len, { false, "runtime_http", "sendto" })) {
    errno = EACCES;
    return -1;
  }
  return o_sendto(fd, buf, len, flags, dest, alen);
}

monethook::hook<int(int)> o_close;
int h_close(int fd)
{
  if (fd >= 0) fuckkeylogger::hooks::detail::clear_connection_state(static_cast<std::uintptr_t>(fd) + 1u);
  return o_close(fd);
}
#endif

void try_monitor_native_network()
{
  if (!fuckkeylogger::core::monitor_native_network()) return;

#ifdef _WIN32
  fuckkeylogger::hooks::win::monitor_native_network(&inspect_win_http_buffer);
#else
  if (!g_native_net_hooked.load(std::memory_order_acquire) || !o_close.applied()) {
    if (void* h = dlopen("libc.so", RTLD_LAZY | RTLD_NOLOAD)) {
      if (!o_send.applied()) {
        if (void* p = dlsym(h, "send")) {
          const auto addr = reinterpret_cast<std::uintptr_t>(p);
          if (mark_address_hooked(addr)) {
            o_send = { addr, h_send };
            if (!hook_succeeded(o_send.apply())) unmark_address_hooked(addr);
          }
        }
      }
      if (!o_sendto.applied()) {
        if (void* p = dlsym(h, "sendto")) {
          const auto addr = reinterpret_cast<std::uintptr_t>(p);
          if (mark_address_hooked(addr)) {
            o_sendto = { addr, h_sendto };
            if (!hook_succeeded(o_sendto.apply())) unmark_address_hooked(addr);
          }
        }
      }
      if (!o_close.applied()) {
        if (void* p = dlsym(h, "close")) {
          const auto addr = reinterpret_cast<std::uintptr_t>(p);
          if (mark_address_hooked(addr)) {
            o_close = { addr, h_close };
            if (!hook_succeeded(o_close.apply())) unmark_address_hooked(addr);
          }
        }
      }
      dlclose(h);
      g_native_net_hooked.store(o_send.applied() && o_sendto.applied(), std::memory_order_release);
    }
  }
#endif

  monethook::library_map::snapshot();
  const auto library_paths = monethook::library_map::snapshot_copy();
  for (const auto& entry : library_paths) {
    if (!fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "ssl")
        && !fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "ssleay")
        && !fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "conscrypt")
        && !fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "curl")
        && !fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "monetloader")
        && !fuckkeylogger::detail::contains_ascii_case_insensitive(entry, "moonloader")) continue;
    loaded_module_handle h = open_loaded_module(entry);
    if (!h) continue;

    auto hook_slot = [](void* sym, auto& counter, auto apply_fn) {
      if (!sym) return;
      std::lock_guard<std::mutex> slot_lock(g_ssl_hook_mutex);
      const std::size_t slot = counter.load(std::memory_order_relaxed);
      if (slot >= 4) return;

      const auto addr = reinterpret_cast<std::uintptr_t>(sym);
      if (!mark_address_hooked(addr)) return;

      bool applied = false;
      if (slot == 0) applied = apply_fn(ssl_slots<0>{}, addr);
      else if (slot == 1) applied = apply_fn(ssl_slots<1>{}, addr);
      else if (slot == 2) applied = apply_fn(ssl_slots<2>{}, addr);
      else if (slot == 3) applied = apply_fn(ssl_slots<3>{}, addr);

      if (applied) counter.store(slot + 1, std::memory_order_relaxed);
      else unmark_address_hooked(addr);
    };

    hook_slot(resolve_module_symbol(h, "SSL_write"), g_ssl_w_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_write = { a, S::h_write };
      if (!hook_succeeded(S::o_write.apply())) return false;
      fuckkeylogger::core::log_info("Installed SSL_write hook in '%s'", entry.c_str());
      return true;
    });
    hook_slot(resolve_module_symbol(h, "SSL_write_ex"), g_ssl_w_ex_idx, [&](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_write_ex = { a, S::h_write_ex };
      if (!hook_succeeded(S::o_write_ex.apply())) return false;
      fuckkeylogger::core::log_info("Installed SSL_write_ex hook in '%s'", entry.c_str());
      return true;
    });
    hook_slot(resolve_module_symbol(h, "SSL_ctrl"), g_ssl_c_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_ctrl = { a, S::h_ctrl };
      return hook_succeeded(S::o_ctrl.apply());
    });
    hook_slot(resolve_module_symbol(h, "SSL_set_tlsext_host_name"), g_ssl_s_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_sni = { a, S::h_sni };
      return hook_succeeded(S::o_sni.apply());
    });
    hook_slot(resolve_module_symbol(h, "SSL_free"), g_ssl_f_idx, [](auto tag, std::uintptr_t a) {
      using S = decltype(tag);
      S::o_free = { a, S::h_free };
      return hook_succeeded(S::o_free.apply());
    });
    close_loaded_module(h);
  }
}

template <std::size_t Slot>
bool restore_ssl_slot()
{
  using S = ssl_slots<Slot>;
  bool restored = true;
  restored = restore_hook(S::o_write) && restored;
  restored = restore_hook(S::o_write_ex) && restored;
  restored = restore_hook(S::o_ctrl) && restored;
  restored = restore_hook(S::o_sni) && restored;
  restored = restore_hook(S::o_free) && restored;
  return restored;
}

bool restore_all_hooks()
{
  bool restored = true;
#ifdef _WIN32
  restored = fuckkeylogger::hooks::win::restore_native_network_hooks() && restored;
#else
  restored = restore_hook(o_send) && restored;
  restored = restore_hook(o_sendto) && restored;
  restored = restore_hook(o_close) && restored;
#endif
  restored = restore_ssl_slot<0>() && restored;
  restored = restore_ssl_slot<1>() && restored;
  restored = restore_ssl_slot<2>() && restored;
  restored = restore_ssl_slot<3>() && restored;
  restored = restore_hook(o_lua_loadx) && restored;
  restored = restore_hook(o_lua_load) && restored;
  restored = restore_hook(o_luaL_loadbufferx) && restored;
  restored = restore_hook(o_luaL_loadbuffer) && restored;
  restored = restore_hook(o_luaL_loadfilex) && restored;
  restored = restore_hook(o_luaL_loadfile) && restored;
  restored = restore_hook(o_lua_pcall) && restored;
  restored = restore_hook(o_lua_resume) && restored;
  restored = restore_hook(o_lua_call) && restored;
  restored = restore_hook(o_lua_close) && restored;
  std::lock_guard<std::mutex> lock(g_hooked_addrs_mutex);
  return restored && g_hooked_addrs.empty();
}

void watcher_loop()
{
  try {
    fuckkeylogger::core::init();
    const bool enabled = fuckkeylogger::core::is_enabled();
    fuckkeylogger::core::samp_add_chat_message(enabled
        ? "FuckKeylogger is active and monitoring this session."
        : "FuckKeylogger is paused by your settings.", enabled ? 0x2ECC71 : 0xF1C40F);

    try {
      try_monitor_native_network();
      try_hook_luajit();
    } catch (const std::exception& error) {
      fuckkeylogger::core::log_warn("The first attempt to install hooks failed. Retrying: %s", error.what());
    } catch (...) {
      fuckkeylogger::core::log_warn("The first attempt to install hooks failed unexpectedly. Retrying.");
    }
    try {
      fuckkeylogger::core::scan_disk_scripts();
    } catch (const std::exception& error) {
      fuckkeylogger::core::log_warn("The startup script scan stopped early: %s", error.what());
    } catch (...) {
      fuckkeylogger::core::log_warn("The startup script scan stopped after an unexpected error.");
    }

    const auto started = std::chrono::steady_clock::now();
    auto next_lua_scan = started + std::chrono::milliseconds(100);
    auto next_native_scan = started + std::chrono::seconds(5);
    auto lua_retry_delay = std::chrono::milliseconds(100);
    while (!g_stop_requested.load(std::memory_order_acquire)) {
      try {
        const auto now = std::chrono::steady_clock::now();
        if (!g_luajit_hooked.load(std::memory_order_acquire) && now >= next_lua_scan) {
          try_hook_luajit();
          if (!g_luajit_hooked.load(std::memory_order_acquire)) {
            lua_retry_delay = std::min(lua_retry_delay * 2,
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::seconds(5)));
          }
          next_lua_scan = now + lua_retry_delay;
        }

        if (now >= next_native_scan) {
          try_monitor_native_network();
          const auto interval = now - started < std::chrono::minutes(1)
              ? std::chrono::seconds(5) : std::chrono::seconds(30);
          next_native_scan = now + interval;
        }

        auto next_wake = next_native_scan;
        if (!g_luajit_hooked.load(std::memory_order_acquire)) next_wake = std::min(next_wake, next_lua_scan);
        std::unique_lock<std::mutex> wait_lock(g_watcher_wait_mutex);
        g_watcher_wait_cv.wait_until(wait_lock, next_wake, [&] {
          return g_stop_requested.load(std::memory_order_acquire);
        });
      } catch (const std::exception& error) {
        fuckkeylogger::core::log_warn("Hook setup failed. Retrying in a moment: %s", error.what());
        next_lua_scan = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        next_native_scan = std::chrono::steady_clock::now() + std::chrono::seconds(5);
      } catch (...) {
        fuckkeylogger::core::log_warn("Hook setup failed after an unexpected error. Retrying in a moment.");
        next_lua_scan = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        next_native_scan = std::chrono::steady_clock::now() + std::chrono::seconds(5);
      }
    }
  } catch (const std::exception& error) {
    fuckkeylogger::core::log_error("The monitoring thread stopped: %s", error.what());
  } catch (...) {
    fuckkeylogger::core::log_error("The monitoring thread stopped after an unexpected error.");
  }
}

}

void fuckkeylogger::hooks::start_watcher()
{
  std::lock_guard<std::mutex> lock(g_watcher_mutex);
  if (g_watcher_thread.joinable() || g_hooks_restore_failed) return;
  fuckkeylogger::core::set_samp_chat_message_callback(queue_samp_chat_message);
  g_stop_requested.store(false, std::memory_order_release);
  g_watcher_thread = std::thread(watcher_loop);
}

void fuckkeylogger::hooks::stop_watcher()
{
  g_stop_requested.store(true, std::memory_order_release);
  g_watcher_wait_cv.notify_all();
  {
    std::lock_guard<std::mutex> lock(g_watcher_mutex);
    if (g_watcher_thread.joinable()) g_watcher_thread.join();
  }
  const bool hooks_restored = restore_all_hooks();
  const bool lua_wrappers_restored = restore_all_lua_wrappers();
  g_hooks_restore_failed = !(hooks_restored && lua_wrappers_restored);
  if (!g_hooks_restore_failed) {
    g_luajit_hooked.store(false, std::memory_order_release);
    g_native_net_hooked.store(false, std::memory_order_release);
    g_ssl_w_idx.store(0, std::memory_order_relaxed);
    g_ssl_c_idx.store(0, std::memory_order_relaxed);
    g_ssl_s_idx.store(0, std::memory_order_relaxed);
    g_ssl_f_idx.store(0, std::memory_order_relaxed);
    g_lua = {};
  }
  g_last_guarded_state.store(nullptr, std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lock(g_states_mutex);
    g_state_labels.clear();
    g_lua_api_states.clear();
    g_guarded_states.clear();
  }
  {
    std::lock_guard<std::mutex> lock(g_native_unload_mutex);
    g_pending_native_unloads.clear();
    g_pending_native_unload_paths.clear();
    g_recently_unloaded_paths.clear();
  }
  g_companion_thread_id.store(0, std::memory_order_release);
  fuckkeylogger::core::set_samp_chat_message_callback(nullptr);
  std::lock_guard<std::mutex> queue_lock(g_samp_chat_queue_mutex);
  g_samp_chat_queue.clear();
  fuckkeylogger::hooks::detail::clear_all_connection_state();
}
