#pragma once
#include <optional>
#include <string>

#include "socket/groups.h"
#include "types/newsletter.h"
#include "utils/media.h"

namespace wa::socket {

// Socket/newsletter.ts (makeNewsletterSocket): WhatsApp channels.
// Calls that Baileys returns untyped hand back the GraphQL result as JSON text.
class NewsletterSocket : public GroupsSocket {
 public:
  NewsletterSocket(auth::Config cfg, auth::AuthState& auth);
  ~NewsletterSocket() override;
  NewsletterSocket(const NewsletterSocket&) = delete;
  NewsletterSocket& operator=(const NewsletterSocket&) = delete;

  NewsletterMetadata newsletterCreate(const std::string& name,
                                      const std::optional<std::string>& description = std::nullopt);
  std::string newsletterUpdate(const std::string& jid, const NewsletterUpdate& updates);
  std::string newsletterSubscribers(const std::string& jid);  // {"subscribers":N}
  // type: invite (key = invite code) | jid (key = ...@newsletter)
  std::optional<NewsletterMetadata> newsletterMetadata(const std::string& type, const std::string& key);
  std::string newsletterFollow(const std::string& jid);
  std::string newsletterUnfollow(const std::string& jid);
  std::string newsletterMute(const std::string& jid);
  std::string newsletterUnmute(const std::string& jid);
  std::string newsletterUpdateName(const std::string& jid, const std::string& name);
  std::string newsletterUpdateDescription(const std::string& jid, const std::string& description);
  // The picture is centre-cropped and resized to 640x640 JPEG, like Baileys.
  std::string newsletterUpdatePicture(const std::string& jid, const utils::MediaInput& content);
  std::string newsletterRemovePicture(const std::string& jid);
  // no reaction = remove ours
  void newsletterReactMessage(const std::string& jid, const std::string& serverId,
                              const std::optional<std::string>& reaction = std::nullopt);
  // The raw <iq> result (<message_updates><messages><message ...>).
  binary::BinaryNode newsletterFetchMessages(const std::string& jid, int count,
                                             std::optional<int64_t> since = std::nullopt,
                                             std::optional<int64_t> after = std::nullopt);
  // Live updates (reactions/views) for a while; returns the duration.
  std::optional<std::string> subscribeNewsletterUpdates(const std::string& jid);
  int64_t newsletterAdminCount(const std::string& jid);
  void newsletterChangeOwner(const std::string& jid, const std::string& newOwnerJid);
  void newsletterDemote(const std::string& jid, const std::string& userJid);
  void newsletterDelete(const std::string& jid);
};

}  // namespace wa::socket
