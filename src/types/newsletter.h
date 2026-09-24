#pragma once
#include <cstdint>
#include <optional>
#include <string>

// Types/Mex.ts NewsletterMetadata / NewsletterUpdate.
namespace wa {

struct NewsletterMetadata {
  std::string id;
  std::optional<std::string> owner;
  std::string name;
  std::optional<std::string> description;
  std::optional<std::string> invite;
  std::optional<int64_t> creationTime;  // creation_time
  std::optional<int64_t> subscribers;
  struct Picture {
    std::optional<std::string> url, directPath, mediaKey, id;
  };
  std::optional<Picture> picture;
  std::optional<std::string> verification;  // VERIFIED | UNVERIFIED
  std::optional<std::string> muteState;     // mute_state: ON | OFF
  std::optional<std::string> role;          // viewer role: ADMIN | GUEST | OWNER | SUBSCRIBER
  // The server's object as-is (Baileys hands newsletterMetadata's result
  // back untyped; the typed fields above are read from it).
  std::string json;
};

// newsletterUpdate: only the set fields change
struct NewsletterUpdate {
  std::optional<std::string> name;
  std::optional<std::string> description;
  std::optional<std::string> picture;  // base64 JPEG, "" removes it
};

}  // namespace wa
