#pragma once
#include <string>
#include <string_view>

#include <google/protobuf/message.h>

// protobufjs `toJSON()` / `fromObject()` equivalents: camelCase field names,
// bytes as base64, 64-bit integers as strings, enums by name. This is how
// Baileys persists protobuf values (e.g. app-state-sync-key) in the key store.
namespace wa::utils {

[[nodiscard]] std::string protoToJson(const google::protobuf::Message& msg);
// Unknown fields are ignored. Returns false on malformed input.
[[nodiscard]] bool protoFromJson(std::string_view json, google::protobuf::Message* msg);

}  // namespace wa::utils
