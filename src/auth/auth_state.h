#pragma once
#include <filesystem>
#include <memory>

#include "auth/creds.h"
#include "auth/keys.h"

namespace wa::auth {

// Types/Auth.ts AuthenticationState: creds + key store. The app owns it and
// passes it to every WASocket it creates (one per connection attempt).
struct AuthState {
  AuthCreds creds;
  std::shared_ptr<SignalKeyStore> keys;
};

// Port of useMultiFileAuthState: a folder with creds.json and one JSON file per
// key, in Baileys' exact format (folders are interchangeable with Baileys).
class MultiFileAuthState {
 public:
  // `keyStore`: see FileKeyStoreOptions (creds.json is always synced).
  explicit MultiFileAuthState(std::filesystem::path folder, FileKeyStoreOptions keyStore = {});

  AuthState& state() { return state_; }
  // Persists creds.json (call on every creds.update, as with Baileys' saveCreds).
  void saveCreds();
  const std::filesystem::path& folder() const { return folder_; }

 private:
  std::filesystem::path folder_;
  AuthState state_;
};

}  // namespace wa::auth
