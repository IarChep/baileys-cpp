#include "socket/business.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "logger.h"
#include "wa_error.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::node;
using binary::S_WHATSAPP_NET;

namespace {
Bytes bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
BinaryNode strNode(std::string tag, std::string content) {  // string content, as Baileys passes it
  return BinaryNode{std::move(tag), {}, std::move(content)};
}
}  // namespace

BusinessSocket::BusinessSocket(auth::Config cfg, auth::AuthState& auth) : MessagesRecvSocket(std::move(cfg), auth) {}

BusinessSocket::~BusinessSocket() { shutdown(); }

utils::CatalogResult BusinessSocket::getCatalog(const std::string& jidIn, std::optional<int> limit,
                                                const std::optional<std::string>& cursor) {
  const auto me = user();
  const std::string jid = binary::jidNormalizedUser(!jidIn.empty() ? jidIn : (me ? me->id : ""));
  std::vector<BinaryNode> params{node("limit", {}, bytes(std::to_string(limit && *limit ? *limit : 10))),
                                 node("width", {}, bytes("100")), node("height", {}, bytes("100"))};
  if (cursor && !cursor->empty()) params.push_back(strNode("after", *cursor));
  const BinaryNode result = query(node(
      "iq", {{"to", S_WHATSAPP_NET}, {"type", "get"}, {"xmlns", "w:biz:catalog"}},
      std::vector<BinaryNode>{node("product_catalog", {{"jid", jid}, {"allow_shop_source", "true"}}, std::move(params))}));
  return utils::parseCatalogNode(result);
}

std::vector<utils::CatalogCollection> BusinessSocket::getCollections(const std::string& jidIn, int limit) {
  const auto me = user();
  const std::string jid = binary::jidNormalizedUser(!jidIn.empty() ? jidIn : (me ? me->id : ""));
  const std::string l = std::to_string(limit);
  const BinaryNode result = query(node(
      "iq", {{"to", S_WHATSAPP_NET}, {"type", "get"}, {"xmlns", "w:biz:catalog"}, {"smax_id", "35"}},
      std::vector<BinaryNode>{node("collections", {{"biz_jid", jid}},
                                   std::vector<BinaryNode>{node("collection_limit", {}, bytes(l)),
                                                           node("item_limit", {}, bytes(l)),
                                                           node("width", {}, bytes("100")),
                                                           node("height", {}, bytes("100"))})}));
  return utils::parseCollectionsNode(result);
}

utils::OrderDetails BusinessSocket::getOrderDetails(const std::string& orderId, const std::string& tokenBase64) {
  const BinaryNode result = query(node(
      "iq", {{"to", S_WHATSAPP_NET}, {"type", "get"}, {"xmlns", "fb:thrift_iq"}, {"smax_id", "5"}},
      std::vector<BinaryNode>{node(
          "order", {{"op", "get"}, {"id", orderId}},
          std::vector<BinaryNode>{node("image_dimensions", {},
                                       std::vector<BinaryNode>{node("width", {}, bytes("100")),
                                                               node("height", {}, bytes("100"))}),
                                  node("token", {}, bytes(tokenBase64))})}));
  return utils::parseOrderDetailsNode(result);
}

std::vector<std::string> BusinessSocket::uploadNecessaryImages(const std::vector<utils::MediaInput>& images) {
  std::vector<std::string> urls;
  for (const utils::MediaInput& img : images) {
    if (!img.url.empty() && img.url.find(".whatsapp.net") != std::string::npos) {
      urls.push_back(img.url);  // already on WhatsApp
      continue;
    }
    const Bytes data = utils::readMediaInput(img, config().tlsCaFile);
    const utils::MediaUploadResult r =
        waUploadToServer(data, "product-catalog-image", base64Encode(crypto::sha256(data)));
    urls.push_back(utils::getUrlFromDirectPath(r.directPath));
  }
  return urls;
}

utils::Product BusinessSocket::productCreate(utils::ProductCreate create) {
  create.isHidden = create.isHidden.value_or(false);
  const std::vector<std::string> urls = uploadNecessaryImages(create.images);
  const BinaryNode productNode = utils::toProductNode(std::nullopt, create, urls, &create.originCountryCode);
  const BinaryNode result = query(node(
      "iq", {{"to", S_WHATSAPP_NET}, {"type", "set"}, {"xmlns", "w:biz:catalog"}},
      std::vector<BinaryNode>{node("product_catalog_add", {{"v", "1"}},
                                   std::vector<BinaryNode>{productNode, strNode("width", "100"), strNode("height", "100")})}));
  const BinaryNode* add = binary::getChild(result, "product_catalog_add");
  const BinaryNode* product = add ? binary::getChild(*add, "product") : nullptr;
  if (!product) throw WaError("Invalid product create response: missing <product>", 400);
  return utils::parseProductNode(*product);
}

utils::Product BusinessSocket::productUpdate(const std::string& productId, const utils::ProductUpdate& update) {
  const std::vector<std::string> urls = uploadNecessaryImages(update.images);
  const BinaryNode productNode = utils::toProductNode(productId, update, urls, nullptr);
  const BinaryNode result = query(node(
      "iq", {{"to", S_WHATSAPP_NET}, {"type", "set"}, {"xmlns", "w:biz:catalog"}},
      std::vector<BinaryNode>{node("product_catalog_edit", {{"v", "1"}},
                                   std::vector<BinaryNode>{productNode, strNode("width", "100"), strNode("height", "100")})}));
  const BinaryNode* edit = binary::getChild(result, "product_catalog_edit");
  const BinaryNode* product = edit ? binary::getChild(*edit, "product") : nullptr;
  if (!product) throw WaError("Invalid product update response: missing <product>", 400);
  return utils::parseProductNode(*product);
}

int64_t BusinessSocket::productDelete(const std::vector<std::string>& productIds) {
  std::vector<BinaryNode> products;
  for (const auto& id : productIds)
    products.push_back(node("product", {}, std::vector<BinaryNode>{node("id", {}, bytes(id))}));
  const BinaryNode result =
      query(node("iq", {{"to", S_WHATSAPP_NET}, {"type", "set"}, {"xmlns", "w:biz:catalog"}},
                 std::vector<BinaryNode>{node("product_catalog_delete", {{"v", "1"}}, std::move(products))}));
  const BinaryNode* del = binary::getChild(result, "product_catalog_delete");
  try {
    return del ? std::stoll(binary::attrOr(*del, "deleted_count", "0")) : 0;
  } catch (...) {
    return 0;
  }
}

BinaryNode BusinessSocket::businessProfileQuery(std::vector<BinaryNode> content) {
  return query(node("iq", {{"to", S_WHATSAPP_NET}, {"type", "set"}, {"xmlns", "w:biz"}},
                    std::vector<BinaryNode>{node("business_profile", {{"v", "3"}, {"mutation_type", "delta"}},
                                                 std::move(content))}));
}

BinaryNode BusinessSocket::updateBusinessProfile(const utils::UpdateBusinessProfile& args) {
  std::vector<BinaryNode> content;
  if (args.address) content.push_back(strNode("address", *args.address));
  if (args.email) content.push_back(strNode("email", *args.email));
  if (args.description) content.push_back(strNode("description", *args.description));
  if (args.websites)
    for (const auto& w : *args.websites) content.push_back(strNode("website", w));
  if (args.hours) {
    std::vector<BinaryNode> days;
    for (const auto& d : args.hours->days) {
      BinaryNode cfg = node("business_hours_config", {{"day_of_week", d.day}, {"mode", d.mode}});
      if (d.mode == "specific_hours") {
        cfg.attrs["open_time"] = d.openTimeInMinutes;
        cfg.attrs["close_time"] = d.closeTimeInMinutes;
      }
      days.push_back(std::move(cfg));
    }
    content.push_back(node("business_hours", {{"timezone", args.hours->timezone}}, std::move(days)));
  }
  return businessProfileQuery(std::move(content));
}

std::string BusinessSocket::updateCoverPhoto(const utils::MediaInput& photo) {
  const Bytes data = utils::readMediaInput(photo, config().tlsCaFile);
  const utils::MediaUploadResult r = waUploadToServer(data, "biz-cover-photo", base64Encode(crypto::sha256(data)));
  businessProfileQuery({node("cover_photo",
                             {{"id", r.fbid}, {"op", "update"}, {"token", r.metaHmac}, {"ts", std::to_string(r.ts)}})});
  return r.fbid;
}

BinaryNode BusinessSocket::removeCoverPhoto(const std::string& id) {
  return businessProfileQuery({node("cover_photo", {{"op", "delete"}, {"id", id}})});
}

}  // namespace wa::socket
