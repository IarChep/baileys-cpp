#pragma once
#include <optional>
#include <string>
#include <vector>

#include "socket/messages_recv.h"
#include "utils/business.h"

namespace wa::socket {

// Socket/business.ts (makeBusinessSocket): WhatsApp Business catalog,
// collections, orders, products and profile edits.
class BusinessSocket : public MessagesRecvSocket {
 public:
  BusinessSocket(auth::Config cfg, auth::AuthState& auth);
  ~BusinessSocket() override;
  BusinessSocket(const BusinessSocket&) = delete;
  BusinessSocket& operator=(const BusinessSocket&) = delete;

  // jid defaults to our own; limit defaults to 10
  utils::CatalogResult getCatalog(const std::string& jid = "", std::optional<int> limit = std::nullopt,
                                  const std::optional<std::string>& cursor = std::nullopt);
  std::vector<utils::CatalogCollection> getCollections(const std::string& jid = "", int limit = 51);
  utils::OrderDetails getOrderDetails(const std::string& orderId, const std::string& tokenBase64);

  // Images not yet on WhatsApp are uploaded first.
  utils::Product productCreate(utils::ProductCreate create);
  utils::Product productUpdate(const std::string& productId, const utils::ProductUpdate& update);
  // Returns how many were deleted.
  int64_t productDelete(const std::vector<std::string>& productIds);

  // The raw <iq> result.
  binary::BinaryNode updateBusinessProfile(const utils::UpdateBusinessProfile& args);
  // Baileys' spelling
  binary::BinaryNode updateBussinesProfile(const utils::UpdateBusinessProfile& args) {
    return updateBusinessProfile(args);
  }
  // Uploads the photo and sets it; returns its id (fbid).
  std::string updateCoverPhoto(const utils::MediaInput& photo);
  binary::BinaryNode removeCoverPhoto(const std::string& id);

 private:
  // Business-profile <iq> with a delta mutation
  binary::BinaryNode businessProfileQuery(std::vector<binary::BinaryNode> content);
  std::vector<std::string> uploadNecessaryImages(const std::vector<utils::MediaInput>& images);
};

}  // namespace wa::socket
