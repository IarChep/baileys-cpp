#pragma once
#include <array>
#include <string>

namespace wa::auth {

// Ported from Baileys SocketConfig (the subset the auth/pairing path reads).
struct Config {
  std::array<int, 3> version{2, 3000, 1035194821};
  std::array<std::string, 2> browser{"Ubuntu", "Chrome"};  // [os, browser]
  bool syncFullHistory = false;
};

}  // namespace wa::auth
