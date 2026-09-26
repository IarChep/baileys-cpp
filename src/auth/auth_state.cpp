#include "auth/auth_state.h"

namespace wa::auth {

MultiFileAuthState::MultiFileAuthState(std::filesystem::path folder, FileKeyStoreOptions keyStore)
    : folder_(std::move(folder)) {
  auto keys = std::make_shared<FileKeyStore>(folder_, keyStore);  // creates the folder
  std::optional<AuthCreds> creds = loadCreds((folder_ / "creds.json").string());
  state_.creds = creds ? std::move(*creds) : initAuthCreds();
  state_.keys = std::move(keys);
}

void MultiFileAuthState::saveCreds() { auth::saveCreds((folder_ / "creds.json").string(), state_.creds); }

}  // namespace wa::auth
