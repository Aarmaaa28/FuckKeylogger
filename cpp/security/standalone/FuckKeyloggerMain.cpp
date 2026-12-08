#include "FuckKeylogger.h"

#ifdef _WIN32

#include "FuckKeyloggerInternal.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <exception>
#include <filesystem>
#include <mutex>
#include <string>

#define FKL_EXPORT __declspec(dllexport)

namespace {

std::mutex g_lifecycle_mutex;
bool g_started = false;
HMODULE g_self_module = nullptr;

std::string module_dir_utf8(HMODULE mod)
{
  wchar_t buffer[MAX_PATH * 4] {};
  const DWORD len = GetModuleFileNameW(mod, buffer, static_cast<DWORD>(sizeof(buffer) / sizeof(buffer[0])));
  if (len == 0 || len >= sizeof(buffer) / sizeof(buffer[0])) return {};
  const std::filesystem::path dir = std::filesystem::path(std::wstring_view(buffer, len)).parent_path();
  return fuckkeylogger::detail::path_to_utf8(dir);
}

void start_once()
{
  std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
  if (g_started) return;

  try {
    const std::string exe_dir = module_dir_utf8(nullptr);
    const std::string asi_dir = g_self_module ? module_dir_utf8(g_self_module) : std::string {};
    fuckkeylogger::core::set_aml_paths(asi_dir, exe_dir, {});
    fuckkeylogger::hooks::start_watcher();
    g_started = true;
  } catch (const std::exception& error) {
    fuckkeylogger::core::log_error("FuckKeylogger could not start: %s", error.what());
  } catch (...) {
    fuckkeylogger::core::log_error("FuckKeylogger could not start after an unexpected error.");
  }
}

void stop_once()
{
  std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
  if (!g_started) return;
  try {
    fuckkeylogger::hooks::stop_watcher();
  } catch (const std::exception& error) {
    fuckkeylogger::core::log_error("FuckKeylogger could not stop cleanly: %s", error.what());
  } catch (...) {
    fuckkeylogger::core::log_error("FuckKeylogger could not stop cleanly after an unexpected error.");
  }
  g_started = false;
}

}  // namespace

extern "C" {

FKL_EXPORT void InitializeASI()
{
  start_once();
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
  if (reason == DLL_PROCESS_ATTACH) {
    g_self_module = module;
    DisableThreadLibraryCalls(module);
    start_once();
  } else if (reason == DLL_PROCESS_DETACH && reserved == nullptr) {
    stop_once();
  }
  return TRUE;
}

}

#else

#include "aml_stuff.h"

#include <atomic>
#include <dlfcn.h>
#include <exception>
#include <jni.h>
#include <mutex>

#define FKL_EXPORT __attribute__((visibility("default")))

namespace {

std::mutex g_lifecycle_mutex;
bool g_started = false;
aml::ModInfo g_mod_info("com.aarmaaa28.fuckkeylogger", "FuckKeylogger", 1, 0, 0, "Aarmaaa28");
std::atomic<aml::IAML*> g_aml { nullptr };

void toast_via_aml(bool long_duration, const char* msg)
{
  if (msg) {
    if (aml::IAML* aml_interface = g_aml.load(std::memory_order_acquire)) {
      aml_interface->ShowToast(long_duration, "%s", msg);
    }
  }
}

void start_once()
{
  std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
  if (g_started) return;

  void* aml_handle = nullptr;
  try {
    using GetInterfaceFn = void* (*)(const char*);
    auto get_iface = reinterpret_cast<GetInterfaceFn>(dlsym(RTLD_DEFAULT, "GetInterface"));
    if (!get_iface && (aml_handle = dlopen("libAML.so", RTLD_LAZY | RTLD_NOLOAD)) != nullptr) {
      get_iface = reinterpret_cast<GetInterfaceFn>(dlsym(aml_handle, "GetInterface"));
    }
    if (get_iface) {
      aml::IAML* aml_interface = reinterpret_cast<aml::IAML*>(get_iface("AMLInterface"));
      g_aml.store(aml_interface, std::memory_order_release);
      if (aml_interface) {
        const char* data_path = aml_interface->GetAndroidDataPath();
        const char* data_root_path = aml_interface->GetAndroidDataRootPath();
        const char* config_path = aml_interface->GetConfigPath();
        fuckkeylogger::core::set_aml_paths(
            data_path ? data_path : "", data_root_path ? data_root_path : "", config_path ? config_path : "");
        fuckkeylogger::core::set_toast_callback(toast_via_aml);
      }
    }
    if (aml_handle) {
      dlclose(aml_handle);
      aml_handle = nullptr;
    }

    fuckkeylogger::hooks::start_watcher();
    g_started = true;
  } catch (const std::exception& error) {
    if (aml_handle) dlclose(aml_handle);
    fuckkeylogger::core::set_toast_callback(nullptr);
    g_aml.store(nullptr, std::memory_order_release);
    fuckkeylogger::core::log_error("FuckKeylogger could not start: %s", error.what());
  } catch (...) {
    if (aml_handle) dlclose(aml_handle);
    fuckkeylogger::core::set_toast_callback(nullptr);
    g_aml.store(nullptr, std::memory_order_release);
    fuckkeylogger::core::log_error("FuckKeylogger could not start after an unexpected error.");
  }
}

void stop_once()
{
  std::lock_guard<std::mutex> lock(g_lifecycle_mutex);
  try {
    fuckkeylogger::hooks::stop_watcher();
  } catch (const std::exception& error) {
    fuckkeylogger::core::log_error("FuckKeylogger could not stop cleanly: %s", error.what());
  } catch (...) {
    fuckkeylogger::core::log_error("FuckKeylogger could not stop cleanly after an unexpected error.");
  }
  fuckkeylogger::core::set_toast_callback(nullptr);
  g_aml.store(nullptr, std::memory_order_release);
  g_started = false;
}

}

extern "C" {

FKL_EXPORT aml::ModInfo* __GetModInfo() { return &g_mod_info; }
FKL_EXPORT void OnModPreLoad() { start_once(); }
FKL_EXPORT void OnModLoad() { start_once(); }
FKL_EXPORT void OnAllModsLoaded() { start_once(); }
FKL_EXPORT void OnModUnload() { stop_once(); }
FKL_EXPORT jint JNI_OnLoad(JavaVM*, void*) { start_once(); return JNI_VERSION_1_6; }

}

#endif
