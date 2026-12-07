#include "FuckKeylogger.h"
#include "FuckKeyloggerInternal.h"

#include <algorithm>
#include <limits>
#include <unordered_set>
#include <utility>

namespace {

constexpr std::size_t kMaxDetectedUrlBytes = 2048;
constexpr std::size_t kMaxDetectedUrlsPerBuffer = 256;
constexpr std::size_t kMaxHttpHeaderScanBytes = 16u * 1024u;

bool is_http_token_char(unsigned char value) noexcept
{
  if ((value >= '0' && value <= '9') || (value >= 'A' && value <= 'Z')
      || (value >= 'a' && value <= 'z')) return true;
  switch (value) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
    case '-': case '.': case '^': case '_': case '`': case '|': case '~':
      return true;
    default:
      return false;
  }
}

bool is_partial_http_method(std::string_view method) noexcept
{
  if (method.empty()) return false;
  for (const std::string_view known : { "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT" }) {
    if (known.size() >= method.size()
        && fuckkeylogger::detail::ascii_case_insensitive_equal(known.substr(0, method.size()), method)) return true;
  }
  return false;
}

bool is_url_char(unsigned char value) noexcept
{
  return (value > 0x20 && value < 0x7f)
      && value != '"' && value != '\'' && value != '`' && value != '<' && value != '>'
      && value != '{' && value != '}' && value != '(' && value != ')'
      && value != ',' && value != ';' && value != '\\' && value != '|' && value != '^';
}

std::size_t find_url_scheme(std::string_view text, std::size_t start, std::size_t& scheme_length)
{
  static constexpr std::string_view https_scheme = "https://";
  static constexpr std::string_view http_scheme = "http://";
  for (std::size_t pos = start; pos < text.size(); ++pos) {
    if (fuckkeylogger::detail::ascii_lower(static_cast<unsigned char>(text[pos])) != 'h') continue;
    const std::string_view candidate = text.substr(pos);
    if (fuckkeylogger::detail::starts_with_ascii_case_insensitive(candidate, https_scheme)) {
      scheme_length = https_scheme.size();
      return pos;
    }
    if (fuckkeylogger::detail::starts_with_ascii_case_insensitive(candidate, http_scheme)) {
      scheme_length = http_scheme.size();
      return pos;
    }
  }
  scheme_length = 0;
  return std::string_view::npos;
}

} // namespace

namespace fuckkeylogger::detail {

std::string_view url_host(std::string_view url) noexcept
{
  const std::size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) return {};

  const std::size_t authority_begin = scheme_end + 3;
  const std::size_t authority_end = url.find_first_of("/?#", authority_begin);
  std::string_view authority = url.substr(authority_begin,
      authority_end == std::string_view::npos ? std::string_view::npos : authority_end - authority_begin);
  if (const std::size_t userinfo_end = authority.rfind('@'); userinfo_end != std::string_view::npos)
    authority.remove_prefix(userinfo_end + 1);
  if (authority.empty()) return {};

  if (authority.front() == '[') {
    const std::size_t bracket_end = authority.find(']');
    return bracket_end == std::string_view::npos ? std::string_view {} : authority.substr(0, bracket_end + 1);
  }
  return authority.substr(0, authority.find(':'));
}

} // namespace fuckkeylogger::detail

std::vector<fuckkeylogger::detected_url> fuckkeylogger::core::extract_urls(std::string_view text, std::string_view layer)
{
  std::vector<detected_url> urls;
  std::vector<detected_url> http_urls;
  std::unordered_set<std::string_view> seen;
  std::size_t search_from = 0;
  while (search_from < text.size() && urls.size() + http_urls.size() < kMaxDetectedUrlsPerBuffer) {
    std::size_t scheme_length = 0;
    const std::size_t pos = find_url_scheme(text, search_from, scheme_length);
    if (pos == std::string_view::npos) break;
    search_from = pos + scheme_length;

    const std::size_t max_end = pos + std::min(text.size() - pos, kMaxDetectedUrlBytes);
    std::size_t end = search_from;
    while (end < max_end && is_url_char(static_cast<unsigned char>(text[end]))) ++end;
    std::string_view candidate = text.substr(pos, end - pos);
    while (!candidate.empty() && (candidate.back() == '.' || candidate.back() == ','
        || candidate.back() == ';' || candidate.back() == ':' || candidate.back() == '!')) {
      candidate.remove_suffix(1);
    }
    if (!candidate.empty() && candidate.back() == ']') {
      const std::size_t authority_start = candidate.find("://") + 3;
      const std::size_t authority_end = candidate.find_first_of("/?#", authority_start);
      const std::size_t bracket_open = candidate.find('[', authority_start);
      const std::size_t bracket_close = candidate.find(']', authority_start);
      const bool closes_ipv6_authority = bracket_open != std::string_view::npos
          && bracket_close == candidate.size() - 1
          && (authority_end == std::string_view::npos || bracket_close < authority_end);
      if (!closes_ipv6_authority) candidate.remove_suffix(1);
    }

    const std::string_view host = fuckkeylogger::detail::url_host(candidate);
    if (host.empty() || fuckkeylogger::detail::is_host_trusted(host) || !seen.insert(candidate).second) continue;
    detected_url detected { std::string(candidate), std::string(layer) };
    if (scheme_length == std::string_view("https://").size()) urls.push_back(std::move(detected));
    else http_urls.push_back(std::move(detected));
  }
  urls.reserve(urls.size() + http_urls.size());
  for (auto& url : http_urls) urls.push_back(std::move(url));
  return urls;
}

bool fuckkeylogger::core::is_http_request_line_candidate(std::string_view data) noexcept
{
  if (data.empty()) return false;
  const std::size_t line_end = data.find_first_of("\r\n");
  const bool partial_line = line_end == std::string_view::npos;
  const std::string_view line = data.substr(0, line_end);
  if (line.empty()) return false;

  const std::size_t method_end = line.find(' ');
  const std::string_view method = line.substr(0, method_end);
  if (method.empty()) return false;
  for (const char value : method) {
    if (!is_http_token_char(static_cast<unsigned char>(value))) return false;
  }
  if (method_end == std::string_view::npos) return partial_line && is_partial_http_method(method);

  const std::size_t target_start = method_end + 1;
  const std::size_t version_start = line.find(' ', target_start);
  if (version_start == std::string_view::npos) {
    for (const char character : line.substr(target_start)) {
      const auto ch = static_cast<unsigned char>(character);
      if (ch <= 0x20 || ch >= 0x7f) return false;
    }
    return partial_line;
  }
  if (version_start == target_start) return false;
  for (const char character : line.substr(target_start, version_start - target_start)) {
    const auto ch = static_cast<unsigned char>(character);
    if (ch <= 0x20 || ch >= 0x7f) return false;
  }

  const std::string_view version = line.substr(version_start + 1);
  constexpr std::string_view kHttpPrefix = "HTTP/";
  if (version.size() < kHttpPrefix.size()) {
    return fuckkeylogger::detail::starts_with_ascii_case_insensitive(kHttpPrefix, version);
  }
  if (!fuckkeylogger::detail::starts_with_ascii_case_insensitive(version, kHttpPrefix)) return false;
  const std::string_view version_number = version.substr(kHttpPrefix.size());
  if (version_number.empty()) return true;
  if (version_number[0] < '0' || version_number[0] > '9') return false;
  if (version_number.size() == 1) return true;
  if (version_number[1] != '.') return false;
  if (version_number.size() == 2) return true;
  if (version_number[2] < '0' || version_number[2] > '9') return false;
  return version_number.size() == 3;
}

std::vector<fuckkeylogger::detected_url> fuckkeylogger::core::analyze_http_payload(
    std::string_view payload, std::string_view fallback_host, bool is_tls, std::string_view layer)
{
  std::vector<detected_url> urls;
  std::unordered_set<std::string> seen;
  auto add_urls = [&](std::string_view text) {
    for (auto& url : extract_urls(text, layer)) {
      if (urls.size() >= kMaxDetectedUrlsPerBuffer) break;
      if (seen.insert(url.url).second) urls.push_back(std::move(url));
    }
  };
  auto trim_ows = [](std::string_view value) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
    return value;
  };
  auto parse_content_length = [](std::string_view value, std::size_t& result) {
    if (value.empty()) return false;
    std::size_t parsed = 0;
    for (const char character : value) {
      const auto ch = static_cast<unsigned char>(character);
      if (ch < '0' || ch > '9') return false;
      const std::size_t digit = static_cast<std::size_t>(ch - '0');
      if (parsed > (std::numeric_limits<std::size_t>::max() - digit) / 10) return false;
      parsed = parsed * 10 + digit;
    }
    result = parsed;
    return true;
  };
  auto skip_chunked_body = [&](std::size_t body_start, std::size_t& next_request) {
    std::size_t pos = body_start;
    for (;;) {
      const std::size_t line_lf = payload.find('\n', pos);
      if (line_lf == std::string_view::npos) return false;
      std::string_view chunk_line = payload.substr(pos, line_lf - pos);
      if (!chunk_line.empty() && chunk_line.back() == '\r') chunk_line.remove_suffix(1);
      const std::size_t extension = chunk_line.find(';');
      chunk_line = chunk_line.substr(0, extension);
      if (chunk_line.empty()) return false;

      std::size_t chunk_size = 0;
      for (const char character : chunk_line) {
        const auto ch = static_cast<unsigned char>(character);
        std::size_t digit = 0;
        if (ch >= '0' && ch <= '9') digit = static_cast<std::size_t>(ch - '0');
        else if (ch >= 'a' && ch <= 'f') digit = static_cast<std::size_t>(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F') digit = static_cast<std::size_t>(ch - 'A' + 10);
        else return false;
        if (chunk_size > (std::numeric_limits<std::size_t>::max() - digit) / 16) return false;
        chunk_size = chunk_size * 16 + digit;
      }
      pos = line_lf + 1;
      if (chunk_size == 0) {
        while (pos < payload.size()) {
          const std::size_t trailer_lf = payload.find('\n', pos);
          if (trailer_lf == std::string_view::npos) return false;
          std::string_view trailer = payload.substr(pos, trailer_lf - pos);
          if (!trailer.empty() && trailer.back() == '\r') trailer.remove_suffix(1);
          pos = trailer_lf + 1;
          if (trailer.empty()) {
            next_request = pos;
            return true;
          }
        }
        return false;
      }
      if (chunk_size > payload.size() - pos) return false;
      pos += chunk_size;
      if (pos < payload.size() && payload[pos] == '\r') {
        if (pos + 1 >= payload.size() || payload[pos + 1] != '\n') return false;
        pos += 2;
      } else if (pos < payload.size() && payload[pos] == '\n') {
        ++pos;
      } else {
        return false;
      }
    }
  };
  auto transfer_encoding_ends_with_chunked = [&](std::string_view value) {
    const std::size_t comma = value.rfind(',');
    const std::string_view final_coding = trim_ows(comma == std::string_view::npos ? value : value.substr(comma + 1));
    return fuckkeylogger::detail::ascii_case_insensitive_equal(final_coding, "chunked");
  };

  std::size_t request_start = 0;
  while (request_start < payload.size()) {
    const std::size_t request_size = std::min(payload.size() - request_start, kMaxHttpHeaderScanBytes);
    const std::string_view request = payload.substr(request_start, request_size);
    if (!is_http_request_line_candidate(request)) break;

    const std::size_t line_end = request.find('\n');
    if (line_end == std::string_view::npos) break;
    std::string_view line = request.substr(0, line_end);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    const std::size_t first_space = line.find(' ');
    const std::size_t second_space = first_space == std::string_view::npos
        ? std::string_view::npos : line.find(' ', first_space + 1);
    if (first_space == std::string_view::npos || second_space == std::string_view::npos
        || second_space <= first_space + 1) break;

    const std::string_view method = line.substr(0, first_space);
    const std::string_view target = line.substr(first_space + 1, second_space - first_space - 1);
    const std::size_t header_start = request_start + line_end + 1;
    const std::size_t header_offset = line_end + 1;
    const std::string_view header_region = request.substr(header_offset);
    std::size_t header_end = request_start + request.size();
    std::size_t body_start = payload.size();
    bool complete_headers = false;

    if (header_region.substr(0, 2) == "\r\n") {
      header_end = header_start;
      body_start = header_start + 2;
      complete_headers = true;
    } else if (header_region.substr(0, 1) == "\n") {
      header_end = header_start;
      body_start = header_start + 1;
      complete_headers = true;
    } else {
      const std::size_t crlf_end = header_region.find("\r\n\r\n");
      const std::size_t lf_end = header_region.find("\n\n");
      if (crlf_end != std::string_view::npos
          && (lf_end == std::string_view::npos || crlf_end <= lf_end)) {
        header_end = header_start + crlf_end;
        body_start = header_start + crlf_end + 4;
        complete_headers = true;
      } else if (lf_end != std::string_view::npos) {
        header_end = header_start + lf_end;
        body_start = header_start + lf_end + 2;
        complete_headers = true;
      }
    }

    std::vector<std::string_view> hosts;
    bool has_transfer_encoding = false;
    bool transfer_encoding_is_chunked = false;
    bool valid_body_framing = true;
    bool valid_headers = true;
    bool has_content_length = false;
    std::size_t content_length = 0;
    const std::string_view header_fields = payload.substr(header_start, header_end - header_start);
    for (std::size_t field_start = 0; field_start < header_fields.size();) {
      const std::size_t field_lf = header_fields.find('\n', field_start);
      const std::size_t field_end = field_lf == std::string_view::npos ? header_fields.size() : field_lf;
      std::string_view field = header_fields.substr(field_start, field_end - field_start);
      if (!field.empty() && field.back() == '\r') field.remove_suffix(1);
      if (field.empty()) break;
      const std::size_t colon = field.find(':');
      if (colon == std::string_view::npos || colon == 0) {
        valid_headers = false;
        break;
      }
      const std::string_view name = field.substr(0, colon);
      const std::string_view value = trim_ows(field.substr(colon + 1));
      for (const char character : name) {
        if (!is_http_token_char(static_cast<unsigned char>(character))) valid_headers = false;
      }
      for (const char character : value) {
        const auto ch = static_cast<unsigned char>(character);
        if ((ch < 0x20 && ch != '\t') || ch == 0x7f) valid_headers = false;
      }
      if (!valid_headers) break;
      if (fuckkeylogger::detail::ascii_case_insensitive_equal(name, "host")) {
        if (!value.empty()) hosts.push_back(value);
      } else if (fuckkeylogger::detail::ascii_case_insensitive_equal(name, "content-length")) {
        std::size_t parsed_length = 0;
        if (!parse_content_length(value, parsed_length)
            || (has_content_length && parsed_length != content_length)) {
          valid_body_framing = false;
        } else {
          has_content_length = true;
          content_length = parsed_length;
        }
      } else if (fuckkeylogger::detail::ascii_case_insensitive_equal(name, "transfer-encoding")) {
        has_transfer_encoding = true;
        transfer_encoding_is_chunked = transfer_encoding_ends_with_chunked(value);
      }
      if (field_lf == std::string_view::npos) break;
      field_start = field_lf + 1;
    }

    if (target.find("://") != std::string_view::npos) {
      add_urls(target);
    } else if (fuckkeylogger::detail::ascii_case_insensitive_equal(method, "CONNECT")) {
      std::string endpoint;
      endpoint.reserve((is_tls ? 8u : 7u) + target.size() + 1);
      endpoint.append(is_tls ? "https://" : "http://");
      endpoint.append(target);
      if (endpoint.find_first_of("/?#", endpoint.find("://") + 3) == std::string::npos) endpoint.push_back('/');
      add_urls(endpoint);
    } else {
      if (hosts.empty() && !fallback_host.empty()) hosts.push_back(fallback_host);
      for (const std::string_view host : hosts) {
        std::string full_url;
        full_url.reserve((is_tls ? 8u : 7u) + host.size() + target.size() + 1);
        full_url.append(is_tls ? "https://" : "http://");
        full_url.append(host);
        if (target.front() != '/') full_url.push_back('/');
        full_url.append(target);
        add_urls(full_url);
      }
    }

    // CONNECT starts a tunnel. Move on only when we know where the body ends;
    // otherwise we could mistake body data for another request.
    if (fuckkeylogger::detail::ascii_case_insensitive_equal(method, "CONNECT") || !complete_headers
        || !valid_headers || !valid_body_framing || (has_transfer_encoding && has_content_length)) break;
    if (has_transfer_encoding) {
      if (!transfer_encoding_is_chunked || !skip_chunked_body(body_start, request_start)) break;
    } else {
      if (has_content_length && content_length > payload.size() - body_start) break;
      request_start = body_start + (has_content_length ? content_length : 0);
    }
  }
  return urls;
}

