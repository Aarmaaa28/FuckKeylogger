#pragma once

#include <cstdint>
#include <exception>
#include <string>
#include <unordered_set>
#include <utility>

namespace monethook {
namespace detail {
  enum class hook_result {
    hook_is_dummy,
    already_hooked,
    not_hooked,
    backend_error,
    success
  };
  hook_result hook(void* symbol, void* replace, void** trampoline);
  hook_result unhook(void* symbol);
}

namespace library_map {
  [[nodiscard]] std::unordered_set<std::string> snapshot_copy();
  void snapshot();
}

template <typename FnPtr>
class fn_hook {
 public:
  using result = monethook::detail::hook_result;
  using func_ptr = FnPtr;

  fn_hook() noexcept
      : address_(0)
      , replace_(nullptr)
      , trampoline_(nullptr)
  {
  }
  fn_hook(std::uintptr_t address, func_ptr replace) noexcept
      : address_(address)
      , replace_(replace)
      , trampoline_(nullptr)
  {
  }
  fn_hook(fn_hook&& from) noexcept
      : hooked_(from.hooked_)
      , address_(from.address_)
      , replace_(from.replace_)
      , trampoline_(from.trampoline_)
  {
    from.hooked_ = false;
    from.address_ = 0;
    from.replace_ = nullptr;
    from.trampoline_ = nullptr;
  }

  fn_hook& operator=(fn_hook&& from) noexcept
  {
    if (this == &from) return *this;
    if (hooked_) {
      restore();
      if (hooked_) return *this;
    }

    hooked_ = from.hooked_;
    address_ = from.address_;
    replace_ = from.replace_;
    trampoline_ = from.trampoline_;

    from.hooked_ = false;
    from.address_ = 0;
    from.replace_ = nullptr;
    from.trampoline_ = nullptr;
    return *this;
  }

  fn_hook(const fn_hook&) = delete;
  fn_hook& operator=(const fn_hook&) = delete;

  result apply()
  {
    if (address_ == 0) return result::hook_is_dummy;
    if (replace_ == nullptr) return result::backend_error;
    if (hooked_) return result::already_hooked;

    const auto status = monethook::detail::hook(reinterpret_cast<void*>(address_),
        reinterpret_cast<void*>(replace_), reinterpret_cast<void**>(&trampoline_));
    if (status == result::success && trampoline_ == nullptr) {
      monethook::detail::unhook(reinterpret_cast<void*>(address_));
      return result::backend_error;
    }
    if (status == result::success) hooked_ = true;
    else trampoline_ = nullptr;
    return status;
  }

  result restore()
  {
    if (!hooked_) return result::not_hooked;
    const auto status = monethook::detail::unhook(reinterpret_cast<void*>(address_));
    if (status == result::success) {
      hooked_ = false;
      trampoline_ = nullptr;
    }
    return status;
  }

  [[nodiscard]] bool applied() const noexcept { return hooked_; }
  [[nodiscard]] std::uintptr_t address() const noexcept { return address_; }

  template <typename... Args>
  auto operator()(Args&&... args) const
  {
    if (!hooked_ || trampoline_ == nullptr) std::terminate();
    return trampoline_(std::forward<Args>(args)...);
  }

 private:
  bool hooked_ = false;
  std::uintptr_t address_;
  func_ptr replace_;
  func_ptr trampoline_;
};

template <typename... T>
class hook;

template <typename R, typename... Args>
class hook<R(Args...)> : public fn_hook<R (*)(Args...)> {
 public:
  using fn_hook<R (*)(Args...)>::fn_hook;
};

}
