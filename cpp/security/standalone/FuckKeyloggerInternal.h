#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace fuckkeylogger::detail {

inline unsigned char ascii_lower(unsigned char value) noexcept
{
  return value >= 'A' && value <= 'Z' ? static_cast<unsigned char>(value + ('a' - 'A')) : value;
}

inline bool ascii_case_insensitive_equal(std::string_view left, std::string_view right) noexcept
{
  if (left.size() != right.size()) return false;
  for (std::size_t i = 0; i < left.size(); ++i) {
    if (ascii_lower(static_cast<unsigned char>(left[i]))
        != ascii_lower(static_cast<unsigned char>(right[i]))) return false;
  }
  return true;
}

inline bool starts_with_ascii_case_insensitive(std::string_view text, std::string_view prefix) noexcept
{
  return text.size() >= prefix.size()
      && ascii_case_insensitive_equal(text.substr(0, prefix.size()), prefix);
}

inline bool ends_with_ascii_case_insensitive(std::string_view text, std::string_view suffix) noexcept
{
  return text.size() >= suffix.size()
      && ascii_case_insensitive_equal(text.substr(text.size() - suffix.size()), suffix);
}

inline bool contains_ascii_case_insensitive(std::string_view text, std::string_view needle) noexcept
{
  if (needle.empty()) return true;
  if (text.size() < needle.size()) return false;
  for (std::size_t pos = 0; pos <= text.size() - needle.size(); ++pos) {
    if (ascii_case_insensitive_equal(text.substr(pos, needle.size()), needle)) return true;
  }
  return false;
}

inline std::string to_lower_ascii(std::string_view text)
{
  std::string result;
  result.reserve(text.size());
  for (const char value : text) {
    result.push_back(static_cast<char>(ascii_lower(static_cast<unsigned char>(value))));
  }
  return result;
}

std::string path_to_utf8(const std::filesystem::path& path);
std::filesystem::path utf8_to_path(std::string_view utf8);
std::string normalize_script_path(std::string_view path);
std::string_view url_host(std::string_view url) noexcept;
bool is_host_trusted(std::string_view host);
bool is_url_trusted(std::string_view url);

}
