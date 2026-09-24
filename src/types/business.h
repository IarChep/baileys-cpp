#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

// Types/Business.ts (the parts chats.ts returns).
namespace wa {

struct WABusinessHours {
  std::string timezone;
  std::vector<std::map<std::string, std::string>> config;  // business_hours_config attrs
};

struct WABusinessProfile {
  std::string wid;
  std::optional<std::string> address;
  std::string description;
  std::vector<std::string> website;
  std::optional<std::string> email;
  std::optional<std::string> category;
  WABusinessHours businessHours;
};

struct BotListInfo {
  std::string jid;
  std::string personaId;
};

}  // namespace wa
