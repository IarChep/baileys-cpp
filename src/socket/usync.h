#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "binary/node.h"

// Port of Baileys/src/WAUSync (USyncQuery, USyncUser, protocols).
namespace wa::socket {

struct USyncUser {
  std::optional<std::string> id, lid, phone, username, usernameKey, type, personaId;
  USyncUser& withId(std::string v) {
    id = std::move(v);
    return *this;
  }
  USyncUser& withLid(std::string v) {
    lid = std::move(v);
    return *this;
  }
  USyncUser& withPhone(std::string v) {
    phone = std::move(v);
    return *this;
  }
  USyncUser& withUsername(std::string v) {
    username = std::move(v);
    return *this;
  }
  USyncUser& withUsernameKey(std::string v) {
    usernameKey = std::move(v);
    return *this;
  }
  USyncUser& withType(std::string v) {
    type = std::move(v);
    return *this;
  }
  USyncUser& withPersonaId(std::string v) {
    personaId = std::move(v);
    return *this;
  }
};

enum class USyncProtocol { Contact, Devices, Status, DisappearingMode, Bot, Lid, Username, Business };

struct DeviceListData {
  uint32_t id = 0;
  uint32_t keyIndex = 0;  // 0 when absent (JS: NaN -> falsy)
  bool isHosted = false;
};
struct KeyIndexData {
  int64_t timestamp = 0;
  Bytes signedKeyIndex;
  std::optional<int64_t> expectedTimestamp;
};
struct ParsedDeviceInfo {
  std::vector<DeviceListData> deviceList;
  std::optional<KeyIndexData> keyIndex;
};
struct StatusData {
  std::optional<std::string> status;  // nullopt = null in JS
  int64_t setAt = 0;                  // unix seconds
};
struct DisappearingModeData {
  int64_t duration = 0;
  int64_t setAt = 0;
};
struct BotProfileCommand {
  std::string name, description;
};
struct BotProfileInfo {
  std::string jid, name, attributes, description, category, personaId, commandsDescription;
  bool isDefault = false;
  std::vector<std::string> prompts;
  std::vector<BotProfileCommand> commands;
};

// One <user> of the result list; a field is set when its protocol replied.
struct USyncResultItem {
  std::string id;
  std::optional<bool> contact;
  std::optional<ParsedDeviceInfo> devices;
  std::optional<StatusData> status;
  std::optional<DisappearingModeData> disappearingMode;
  std::optional<BotProfileInfo> bot;
  std::optional<std::string> lid;
  std::optional<std::string> username;
  // <business><verified_name>: the VerifiedNameCertificate's name (a business or a bot); not in
  // Baileys - whatsmeow's GetUserInfo asks for it.
  std::optional<std::string> verifiedName;
};

struct USyncQueryResult {
  std::vector<USyncResultItem> list;
  std::vector<USyncResultItem> sideList;  // not parsed by Baileys either
};

class USyncQuery {
 public:
  std::vector<USyncProtocol> protocols;
  std::vector<USyncUser> users;
  std::string context = "interactive";
  std::string mode = "query";

  USyncQuery& withMode(std::string m) {
    mode = std::move(m);
    return *this;
  }
  USyncQuery& withContext(std::string c) {
    context = std::move(c);
    return *this;
  }
  USyncQuery& withUser(USyncUser u) {
    users.push_back(std::move(u));
    return *this;
  }
  USyncQuery& withContactProtocol() { return with(USyncProtocol::Contact); }
  USyncQuery& withDeviceProtocol() { return with(USyncProtocol::Devices); }
  USyncQuery& withStatusProtocol() { return with(USyncProtocol::Status); }
  USyncQuery& withDisappearingModeProtocol() { return with(USyncProtocol::DisappearingMode); }
  USyncQuery& withBotProfileProtocol() { return with(USyncProtocol::Bot); }
  USyncQuery& withLIDProtocol() { return with(USyncProtocol::Lid); }
  USyncQuery& withUsernameProtocol() { return with(USyncProtocol::Username); }
  USyncQuery& withBusinessProtocol() { return with(USyncProtocol::Business); }

  // socket.ts executeUSyncQuery: the <iq xmlns="usync"> request (sid = message tag).
  binary::BinaryNode toNode(const std::string& sid) const;
  // parseUSyncQueryResult; nullopt unless the reply is type="result".
  std::optional<USyncQueryResult> parseResult(const binary::BinaryNode& result) const;

 private:
  USyncQuery& with(USyncProtocol p) {
    protocols.push_back(p);
    return *this;
  }
};

const char* protocolName(USyncProtocol p);

}  // namespace wa::socket
