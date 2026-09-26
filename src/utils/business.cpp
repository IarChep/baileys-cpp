#include "utils/business.h"

#include "binary/node_utils.h"
#include "common.h"

namespace wa::utils {

using binary::BinaryNode;
using binary::getChild;
using binary::getChildren;
using binary::getChildString;

namespace {
Bytes bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
int64_t number(const std::optional<std::string>& s) {  // +str (NaN -> 0)
  return s ? parseInt(*s).value_or(0) : 0;
}
std::optional<std::string> childString(const BinaryNode* n, std::string_view tag) {
  return n ? getChildString(*n, tag) : std::nullopt;
}
CatalogStatus parseStatusInfo(const BinaryNode& n) {
  const BinaryNode* s = getChild(n, "status_info");
  return {childString(s, "status").value_or(""), childString(s, "can_appeal") == std::optional<std::string>("true")};
}
}  // namespace

Product parseProductNode(const BinaryNode& node) {
  Product p;
  p.isHidden = binary::attrOr(node, "is_hidden") == "true";
  p.id = getChildString(node, "id").value_or("");
  const BinaryNode* media = getChild(node, "media");
  const BinaryNode* img = media ? getChild(*media, "image") : nullptr;
  if (auto r = childString(img, "request_image_url")) p.imageUrls["requested"] = *r;
  if (auto o = childString(img, "original_image_url")) p.imageUrls["original"] = *o;
  if (auto s = childString(getChild(node, "status_info"), "status")) p.reviewStatus["whatsapp"] = *s;
  p.name = getChildString(node, "name").value_or("");
  p.retailerId = getChildString(node, "retailer_id");
  p.url = getChildString(node, "url");
  p.description = getChildString(node, "description").value_or("");
  p.price = number(getChildString(node, "price"));
  p.currency = getChildString(node, "currency").value_or("");
  return p;
}

CatalogResult parseCatalogNode(const BinaryNode& node) {
  CatalogResult r;
  const BinaryNode* catalog = getChild(node, "product_catalog");
  if (!catalog) return r;
  for (const BinaryNode* p : getChildren(*catalog, "product")) r.products.push_back(parseProductNode(*p));
  if (const BinaryNode* paging = getChild(*catalog, "paging")) r.nextPageCursor = getChildString(*paging, "after");
  return r;
}

std::vector<CatalogCollection> parseCollectionsNode(const BinaryNode& node) {
  std::vector<CatalogCollection> out;
  const BinaryNode* collections = getChild(node, "collections");
  if (!collections) return out;
  for (const BinaryNode* c : getChildren(*collections, "collection")) {
    CatalogCollection col;
    col.id = getChildString(*c, "id").value_or("");
    col.name = getChildString(*c, "name").value_or("");
    for (const BinaryNode* p : getChildren(*c, "product")) col.products.push_back(parseProductNode(*p));
    col.status = parseStatusInfo(*c);
    out.push_back(std::move(col));
  }
  return out;
}

OrderDetails parseOrderDetailsNode(const BinaryNode& node) {
  OrderDetails d;
  const BinaryNode* order = getChild(node, "order");
  if (!order) return d;
  for (const BinaryNode* p : getChildren(*order, "product")) {
    OrderProduct op;
    op.id = getChildString(*p, "id").value_or("");
    op.name = getChildString(*p, "name").value_or("");
    op.imageUrl = childString(getChild(*p, "image"), "url").value_or("");
    op.price = number(getChildString(*p, "price"));
    op.currency = getChildString(*p, "currency").value_or("");
    op.quantity = number(getChildString(*p, "quantity"));
    d.products.push_back(std::move(op));
  }
  const BinaryNode* price = getChild(*order, "price");
  d.price.total = number(childString(price, "total"));
  d.price.currency = childString(price, "currency").value_or("");
  return d;
}

BinaryNode toProductNode(const std::optional<std::string>& productId, const ProductUpdate& product,
                         const std::vector<std::string>& imageUrls,
                         const std::optional<std::string>* originCountryCode) {
  std::map<std::string, std::string> attrs;
  std::vector<BinaryNode> content;
  if (productId) content.push_back(binary::node("id", {}, bytes(*productId)));
  content.push_back(binary::node("name", {}, bytes(product.name)));
  content.push_back(binary::node("description", {}, bytes(product.description)));
  if (product.retailerId) content.push_back(binary::node("retailer_id", {}, bytes(*product.retailerId)));
  if (!imageUrls.empty()) {
    std::vector<BinaryNode> images;
    for (const auto& url : imageUrls)
      images.push_back(binary::node("image", {}, std::vector<BinaryNode>{binary::node("url", {}, bytes(url))}));
    content.push_back(binary::node("media", {}, std::move(images)));
  }
  content.push_back(binary::node("price", {}, bytes(std::to_string(product.price))));
  content.push_back(binary::node("currency", {}, bytes(product.currency)));
  if (originCountryCode) {
    if (!*originCountryCode) {
      attrs["compliance_category"] = "COUNTRY_ORIGIN_EXEMPT";
    } else {
      content.push_back(
          binary::node("compliance_info", {},
                       std::vector<BinaryNode>{binary::node("country_code_origin", {}, bytes(**originCountryCode))}));
    }
  }
  if (product.isHidden) attrs["is_hidden"] = *product.isHidden ? "true" : "false";
  return binary::node("product", std::move(attrs), std::move(content));
}

}  // namespace wa::utils
