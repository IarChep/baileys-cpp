#pragma once
#include "binary/node.h"
#include "types/contact.h"

namespace wa::utils {
// Socket/groups.ts extractGroupMetadata: parses the <group> child of `result`.
// Throws WaError (with the server's code) when there is none.
GroupMetadata extractGroupMetadata(const binary::BinaryNode& result);
// The participant objects Baileys builds from <participant> children.
GroupParticipant participantFromNode(const binary::BinaryNode& participant);
}  // namespace wa::utils
