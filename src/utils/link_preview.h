#pragma once
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "utils/messages.h"

// Port of Baileys/src/Utils/link-preview.ts and the parts of link-preview-js
// it uses: fetch the page, read its title / description / images like
// cheerio would, and make a JPEG thumbnail of the first image.
namespace wa::utils {

struct UrlInfoOptions {
  int thumbnailWidth = 192;  // THUMBNAIL_WIDTH_PX
  int timeoutMs = 3000;
  std::string tlsCaFile;
  std::string proxy;  // Config::fetchAgent
  // How to reach the host: as Config::addressCache / Config::ipFamily, which the socket fills in
  // when unset; outside a socket unset is the process's cache and either IP version.
  std::shared_ptr<CacheStore<std::string>> addressCache;
  std::optional<net::IpFamily> ipFamily;
  std::map<std::string, std::string> headers;
  // Set (generateHighQualityLinkPreview) to upload the full image as the
  // preview's high-quality thumbnail.
  MediaUploadFn uploadImage;
  // Allow private / loopback hosts (tests, intranets); link-preview-js refuses them.
  bool allowPrivateHosts = false;
};

// link-preview-js parseTextResponse: what a page offers for a preview.
struct LinkPreviewInfo {
  std::string url;
  std::string title;
  std::optional<std::string> description;
  std::vector<std::string> images;  // absolute URLs
};
[[nodiscard]] LinkPreviewInfo parseLinkPreviewHtml(const std::string& html, const std::string& url);

// link-preview-js REGEX_VALID_URL: http(s)/ftp URLs to public hosts only
// (no private/loopback IPs, *.local, *.internal, nip.io, sslip.io).
[[nodiscard]] bool isValidPreviewUrl(const std::string& url, bool allowPrivateHosts = false);

// Resolves `ref` against `base` (new URL(ref, base).href, simplified).
[[nodiscard]] std::string resolveUrl(const std::string& ref, const std::string& base);

// getUrlInfo: nullopt when the page has no title (or is not HTML).
// Throws on network errors, like Baileys (generateLinkPreviewIfRequired
// logs and ignores them).
[[nodiscard]] std::optional<UrlInfo> getUrlInfo(const std::string& text, const UrlInfoOptions& opts = {});

}  // namespace wa::utils
