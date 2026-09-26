#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "binary/node.h"
#include "utils/media.h"

// Port of Baileys/src/Utils/business.ts and Types/Product.ts / Bussines.ts.
namespace wa::utils {

struct CatalogStatus {
  std::string status;
  bool canAppeal = false;
};

// Prices are WhatsApp's integer amounts (1000 = 1.00 in the currency).
struct Product {
  std::string id;
  std::map<std::string, std::string> imageUrls;     // requested, original
  std::map<std::string, std::string> reviewStatus;  // whatsapp
  std::string availability = "in stock";
  std::string name;
  std::optional<std::string> retailerId;
  std::optional<std::string> url;
  std::string description;
  int64_t price = 0;
  std::string currency;
  bool isHidden = false;
};

// productUpdate input (ProductUpdate)
struct ProductUpdate {
  std::string name;
  std::optional<std::string> retailerId;
  std::string description;
  int64_t price = 0;
  std::string currency;
  std::optional<bool> isHidden;
  // Already on WhatsApp (a URL containing ".whatsapp.net") or uploaded first.
  std::vector<MediaInput> images;
};
// productCreate input (ProductCreate): nullopt origin = COUNTRY_ORIGIN_EXEMPT
struct ProductCreate : ProductUpdate {
  std::optional<std::string> originCountryCode;
};

struct CatalogCollection {
  std::string id;
  std::string name;
  std::vector<Product> products;
  CatalogStatus status;
};

struct OrderProduct {
  std::string id;
  std::string imageUrl;
  std::string name;
  int64_t quantity = 0;
  std::string currency;
  int64_t price = 0;
};
struct OrderDetails {
  struct Price {
    int64_t total = 0;
    std::string currency;
  } price;
  std::vector<OrderProduct> products;
};

struct CatalogResult {
  std::vector<Product> products;
  std::optional<std::string> nextPageCursor;
};

// updateBussinesProfile input (UpdateBussinesProfileProps)
struct BusinessHoursDay {
  std::string day;                                    // sun | mon | tue | wed | thu | fri | sat
  std::string mode;                                   // specific_hours | open_24h | appointment_only
  std::string openTimeInMinutes, closeTimeInMinutes;  // specific_hours only
};
struct UpdateBusinessProfile {
  std::optional<std::string> address;
  std::optional<std::vector<std::string>> websites;
  std::optional<std::string> email;
  std::optional<std::string> description;
  struct Hours {
    std::string timezone;
    std::vector<BusinessHoursDay> days;
  };
  std::optional<Hours> hours;
};

[[nodiscard]] CatalogResult parseCatalogNode(const binary::BinaryNode& node);
[[nodiscard]] std::vector<CatalogCollection> parseCollectionsNode(const binary::BinaryNode& node);
[[nodiscard]] OrderDetails parseOrderDetailsNode(const binary::BinaryNode& node);
[[nodiscard]] Product parseProductNode(const binary::BinaryNode& productNode);
// `imageUrls`: the uploaded images. `originCountryCode`: nullptr when the
// input has no such field (updates), else the create's value.
[[nodiscard]] binary::BinaryNode toProductNode(const std::optional<std::string>& productId,
                                               const ProductUpdate& product, const std::vector<std::string>& imageUrls,
                                               const std::optional<std::string>* originCountryCode);

}  // namespace wa::utils
