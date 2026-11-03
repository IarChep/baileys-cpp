#include "auth/auth_state.h"

namespace wa::auth {

Result<MultiFileAuthState> MultiFileAuthState::open(std::filesystem::path folder, FileKeyStoreOptions keyStore) {
  MultiFileAuthState out(std::move(folder));
  WA_TRY(keys, FileKeyStore::open(out.folder_, keyStore));  // creates the folder
  WA_TRY(creds, loadCreds((out.folder_ / "creds.json").string()));
  out.state_.creds = creds ? std::move(*creds) : initAuthCreds();
  out.state_.keys = std::move(keys);
  return out;
}

Result<void> MultiFileAuthState::saveCreds() { return auth::saveCreds((folder_ / "creds.json").string(), state_.creds); }

}  // namespace wa::auth
