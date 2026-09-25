#pragma once
#include <map>
#include <string>
#include <vector>

#include "binary/node.h"
#include "types/contact.h"

namespace wa::utils {
// Socket/groups.ts extractGroupMetadata: parses the <group> child of `result`.
// Throws WaError (with the server's code) when there is none.
GroupMetadata extractGroupMetadata(const binary::BinaryNode& result);
// communities.ts extractCommunityMetadata: parses the <community> child.
GroupMetadata extractCommunityMetadata(const binary::BinaryNode& result);
// <action><participant jid error?/>...</action> of a participants update
std::vector<GroupParticipantResult> participantResults(const binary::BinaryNode& result, const std::string& action);
// <membership_requests_action><action><participant .../></action>
std::vector<GroupRequestResult> membershipRequestResults(const binary::BinaryNode& result, const std::string& action);
// <membership_approval_requests>: each request's attributes
std::vector<std::map<std::string, std::string>> membershipApprovalRequests(const binary::BinaryNode& result);
// The participant objects Baileys builds from <participant> children.
GroupParticipant participantFromNode(const binary::BinaryNode& participant);
}  // namespace wa::utils
