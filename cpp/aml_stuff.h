#pragma once
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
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

    // AML expects lowercase GUIDs.
    for (char& ch : szGUID) {
      if (ch == '\0') break;
      ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }

    version.major = static_cast<unsigned short>(major);
    version.minor = static_cast<unsigned short>(minor);
    version.revision = static_cast<unsigned short>(patch);
    version.build = 0;
  }

  const char* GUID() const { return szGUID; }
  const char* Name() const { return szName; }
  const char* VersionString() const { return szVersion; }
  const char* Author() const { return szAuthor; }
  unsigned short Major() const { return version.major; }
  unsigned short Minor() const { return version.minor; }
  unsigned short Revision() const { return version.revision; }
  unsigned short Build() const { return version.build; }

 private:
  char szGUID[48];
  char szName[48];
  char szVersion[24];
  char szAuthor[48];
  ModVersion version;
};

// The vtable order below is part of the AML interface. Keep it unchanged.
class IAML {
 public:
  // AML 1.0.0.0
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

  // AML 1.0.0.4
  virtual const char* GetDataPath() = 0;

  // AML 1.0.0.5
  virtual const char* GetAndroidDataPath() = 0;
  virtual uintptr_t GetSym(uintptr_t libAddr, const char* sym) = 0;

  // AML 1.0.0.6
  virtual uintptr_t GetLibLength(const char* szLib) = 0;
  virtual int Redirect(uintptr_t addr, uintptr_t to) = 0;
  virtual void PlaceBL(uintptr_t addr, uintptr_t dest) = 0;
  virtual void PlaceBLX(uintptr_t addr, uintptr_t dest) = 0;
  virtual uintptr_t PatternScan(const char* pattern, const char* soLib) = 0;
  virtual uintptr_t PatternScan(const char* pattern, uintptr_t libStart, uintptr_t scanLen) = 0;

  // AML 1.0.1
  virtual void PatchForThumb(bool forThumb) = 0;
  virtual const char* GetFeatures() = 0;
  virtual void HookVtableFunc(void* ptr, unsigned int funcNum, void* fnAddress,
      void** orgFnAddress = nullptr, bool instantiate = false) = 0;
  virtual bool IsGameFaked() = 0;
  virtual const char* GetRealCurrentGame() = 0;
  virtual void* GetLibHandle(const char* soLib) = 0;
  virtual void* GetLibHandle(uintptr_t addr) = 0;
  // These xDL calls are always available and return 0 when xDL is not in use.
  virtual bool IsCorrectXDLHandle(void* ptr) = 0;
  virtual uintptr_t GetLibXDL(void* ptr) = 0;
  virtual uintptr_t GetAddrBaseXDL(uintptr_t addr) = 0;
  virtual size_t GetSymSizeXDL(void* ptr) = 0;
  virtual const char* GetSymNameXDL(void* ptr) = 0;

  // AML 1.0.2
  virtual void ShowToast(bool longerDuration, const char* fmt, ...) = 0;
  virtual bool DownloadFile(const char* url, const char* saveto) = 0;
  virtual bool DownloadFileToData(const char* url, char* out, size_t outLen) = 0;
  virtual void FileMD5(const char* path, char* out, size_t out_len) = 0;
  virtual int GetModsLoadedCount() = 0;
  virtual JNIEnv* GetJNIEnvironment() = 0;
  virtual jobject GetAppContextObject() = 0;

  // AML 1.0.2.1
  virtual bool HasModOfBiggerVersion(const char* szGUID, const char* szVersion) = 0;

  // AML 1.0.4
  virtual void HookVtableFunc(void* ptr, unsigned int funcNum, unsigned int count,
      void* fnAddress, void** orgFnAddress = nullptr, bool instantiate = false) = 0;
  virtual int PlaceNOP4(uintptr_t addr, size_t count = 1) = 0;
  virtual const char* GetAndroidDataRootPath() = 0;
  virtual bool HookB(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;
  virtual bool HookBL(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;
  virtual bool HookBLX(void* handle, void* fnAddress, void** orgFnAddress = nullptr) = 0;

  void Write(uintptr_t dest, const char* str, size_t size) { Write(dest, reinterpret_cast<uintptr_t>(str), size); }
  void Write(uintptr_t dest, const char* str) { Write(dest, str, std::strlen(str)); }

  void Write8(uintptr_t dest, uint8_t value)
  {
    const uint8_t bytes = value;
    Write(dest, reinterpret_cast<uintptr_t>(&bytes), sizeof(bytes));
  }

  void Write16(uintptr_t dest, uint16_t value)
  {
    const uint16_t bytes = value;
    Write(dest, reinterpret_cast<uintptr_t>(&bytes), sizeof(bytes));
  }

  void Write32(uintptr_t dest, uint32_t value)
  {
    const uint32_t bytes = value;
    Write(dest, reinterpret_cast<uintptr_t>(&bytes), sizeof(bytes));
  }

  void WriteAddr(uintptr_t dest, uintptr_t addr)
  {
    const uintptr_t bytes = addr;
    Write(dest, reinterpret_cast<uintptr_t>(&bytes), sizeof(bytes));
  }

  void WriteAddr(uintptr_t dest, void* addr)
  {
    const uintptr_t bytes = reinterpret_cast<uintptr_t>(addr);
    Write(dest, reinterpret_cast<uintptr_t>(&bytes), sizeof(bytes));
  }

  // Handy when HookVtableFunc already created the table for you.
  void** GetVtable(void* ptr) { return *reinterpret_cast<void***>(ptr); }
  void SetVtable(void* ptr, void** vtable) { *reinterpret_cast<void***>(ptr) = vtable; }
};

} // namespace aml
