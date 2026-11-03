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
  // Creates the folder and reads creds.json (fresh creds when it is missing). An
  // error when the folder cannot be created or creds.json cannot be read as creds.
  // `keyStore`: see FileKeyStoreOptions (creds.json is always synced).
  [[nodiscard]] static Result<MultiFileAuthState> open(std::filesystem::path folder, FileKeyStoreOptions keyStore = {});

  AuthState& state() { return state_; }
  // Persists creds.json (call on every creds.update, as with Baileys' saveCreds).
  Result<void> saveCreds();
  const std::filesystem::path& folder() const { return folder_; }

 private:
  explicit MultiFileAuthState(std::filesystem::path folder) : folder_(std::move(folder)) {}
  std::filesystem::path folder_;
  AuthState state_;
};

}  // namespace wa::auth
