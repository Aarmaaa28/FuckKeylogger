#pragma once
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <dlfcn.h>
#include <jni.h>

namespace aml {

struct ModVersion {
  unsigned short major;
  unsigned short minor;
  unsigned short revision;
  unsigned short build;
};

class ModInfo {
 public:
  ModInfo(const char* guid, const char* name, int major, int minor, int patch, const char* author)
  {
    std::snprintf(szGUID, sizeof(szGUID), "%s", guid ? guid : "");
    std::snprintf(szName, sizeof(szName), "%s", name ? name : "");
    std::snprintf(szVersion, sizeof(szVersion), "%s", PROJECT_VERSION);
    std::snprintf(szAuthor, sizeof(szAuthor), "%s", author ? author : "");

    for (char& ch : szGUID) {
      if (ch == '\0') break;
      ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }

    version.major = static_cast<unsigned short>(major);
    version.minor = static_cast<unsigned short>(minor);
    version.revision = static_cast<unsigned short>(patch);
    version.build = 0;
  }

 private:
  char szGUID[48];
  char szName[48];
  char szVersion[24];
  char szAuthor[48];
  ModVersion version;
};

// AML dispatches through this vtable; changing the order breaks the loader ABI.
class IAML {
 public:
  virtual const char* GetCurrentGame() = 0;
  virtual const char* GetConfigPath() = 0;
  virtual bool HasMod(const char* szGUID) = 0;
  virtual bool HasModOfVersion(const char* szGUID, const char* szVersion) = 0;
  virtual uintptr_t GetLib(const char* szLib) = 0;
  virtual uintptr_t GetSym(void* handle, const char* sym) = 0;
  virtual bool Hook(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;
  virtual bool HookPLT(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;
  virtual int Unprot(uintptr_t handle, size_t len = 4096) = 0;
  virtual void Write(uintptr_t dest, uintptr_t src, size_t size) = 0;
  virtual void Read(uintptr_t src, uintptr_t dest, size_t size) = 0;
  virtual int PlaceNOP(uintptr_t addr, size_t count = 1) = 0;
  virtual int PlaceJMP(uintptr_t addr, uintptr_t dest) = 0;
  virtual int PlaceRET(uintptr_t addr) = 0;

  virtual const char* GetDataPath() = 0;

  virtual const char* GetAndroidDataPath() = 0;
  virtual uintptr_t GetSym(uintptr_t libAddr, const char* sym) = 0;

  virtual uintptr_t GetLibLength(const char* szLib) = 0;
  virtual int Redirect(uintptr_t addr, uintptr_t to) = 0;
  virtual void PlaceBL(uintptr_t addr, uintptr_t dest) = 0;
  virtual void PlaceBLX(uintptr_t addr, uintptr_t dest) = 0;
  virtual uintptr_t PatternScan(const char* pattern, const char* soLib) = 0;
  virtual uintptr_t PatternScan(const char* pattern, uintptr_t libStart, uintptr_t scanLen) = 0;

  virtual void PatchForThumb(bool forThumb) = 0;
  virtual const char* GetFeatures() = 0;
  virtual void HookVtableFunc(void* ptr, unsigned int funcNum, void* fnAddress,
      void** orgFnAddress = nullptr, bool instantiate = false) = 0;
  virtual bool IsGameFaked() = 0;
  virtual const char* GetRealCurrentGame() = 0;
  virtual void* GetLibHandle(const char* soLib) = 0;
  virtual void* GetLibHandle(uintptr_t addr) = 0;
  virtual bool IsCorrectXDLHandle(void* ptr) = 0;
  virtual uintptr_t GetLibXDL(void* ptr) = 0;
  virtual uintptr_t GetAddrBaseXDL(uintptr_t addr) = 0;
  virtual size_t GetSymSizeXDL(void* ptr) = 0;
  virtual const char* GetSymNameXDL(void* ptr) = 0;

  virtual void ShowToast(bool longerDuration, const char* fmt, ...) = 0;
  virtual bool DownloadFile(const char* url, const char* saveto) = 0;
  virtual bool DownloadFileToData(const char* url, char* out, size_t outLen) = 0;
  virtual void FileMD5(const char* path, char* out, size_t out_len) = 0;
  virtual int GetModsLoadedCount() = 0;
  virtual JNIEnv* GetJNIEnvironment() = 0;
  virtual jobject GetAppContextObject() = 0;

  virtual bool HasModOfBiggerVersion(const char* szGUID, const char* szVersion) = 0;

  virtual void HookVtableFunc(void* ptr, unsigned int funcNum, unsigned int count,
      void* fnAddress, void** orgFnAddress = nullptr, bool instantiate = false) = 0;
  virtual int PlaceNOP4(uintptr_t addr, size_t count = 1) = 0;
  virtual const char* GetAndroidDataRootPath() = 0;
  virtual bool HookB(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;
  virtual bool HookBL(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;
  virtual bool HookBLX(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;


};

}
