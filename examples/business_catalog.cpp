// WhatsApp Business: a business's profile and product catalog, and (for your
// own business account) adding a product.
//
//   ./business_catalog show PHONE_OR_JID
//   ./business_catalog add "Name" PRICE CURRENCY IMAGE [DESCRIPTION]
//                                  (PRICE in units, e.g. 12.50; own catalog)
#include <cmath>
#include <iostream>

#include "common/example.h"

namespace {

void printProduct(const wa::utils::Product& p) {
  std::cout << "  [" << p.id << "] " << p.name << " - " << double(p.price) / 1000 << " " << p.currency
            << (p.isHidden ? " (hidden)" : "") << "\n";
  if (!p.description.empty()) std::cout << "      " << p.description << "\n";
  if (auto it = p.imageUrls.find("requested"); it != p.imageUrls.end()) std::cout << "      " << it->second << "\n";
}

int command(example::Socket& sock, const std::vector<std::string>& a) {
  auto arg = [&](size_t i) { return i < a.size() ? a[i] : std::string(); };
  if (arg(0) == "show") {
    const std::string jid = example::toJid(arg(1));
    if (auto profile = sock.getBusinessProfile(jid)) {
      std::cout << "business " << profile->wid << "\n  " << profile->description << "\n";
      if (profile->category) std::cout << "  category: " << *profile->category << "\n";
      if (profile->address) std::cout << "  address: " << *profile->address << "\n";
      if (profile->email) std::cout << "  email: " << *profile->email << "\n";
      for (const auto& w : profile->website) std::cout << "  web: " << w << "\n";
    } else {
      std::cout << jid << " is not a business account\n";
    }
    std::optional<std::string> cursor;
    do {  // the catalog comes in pages
      const auto page = sock.getCatalog(jid, 10, cursor);
      for (const auto& p : page.products) printProduct(p);
      cursor = page.nextPageCursor;
    } while (cursor && !cursor->empty());
    for (const auto& c : sock.getCollections(jid))
      std::cout << "collection \"" << c.name << "\": " << c.products.size() << " products\n";
  } else if (arg(0) == "add") {
    wa::utils::ProductCreate p;
    p.name = arg(1);
    p.price = std::llround(std::stod(arg(2).empty() ? "0" : arg(2)) * 1000);
    p.currency = arg(3);
    p.images = {wa::utils::MediaInput::fromFile(arg(4))};
    p.description = arg(5);
    std::cout << "created:\n";
    printProduct(sock.productCreate(p));
  } else {
    std::cerr << "unknown command (see --help)\n";
    return 2;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  const auto opts = example::parseArgs(argc, argv,
                                       "usage: business_catalog show PHONE_OR_JID |\n"
                                       "       add NAME PRICE CURRENCY IMAGE [DESCRIPTION]");
  if (opts.args.empty()) {
    std::cerr << "usage: business_catalog COMMAND ... (--help)\n";
    return 2;
  }
  int result = 1;
  auto cfg = example::makeConfig();
  cfg.markOnlineOnConnect = false;
  example::Hooks hooks;
  hooks.onOpen = [&](example::Socket& sock) {
    try {
      result = command(sock, opts.args);
    } catch (const wa::WaError& e) {
      std::cout << "failed: " << e.what() << " (" << e.statusCode << ")\n";
    }
    example::stop();
  };
  const int rc = example::run(opts, cfg, hooks);
  return rc ? rc : result;
}
