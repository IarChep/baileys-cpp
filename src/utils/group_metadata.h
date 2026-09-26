#pragma once
#include <map>
#include <string>
#include <vector>

#include "binary/node.h"
#include "types/contact.h"

namespace wa::utils {
// Socket/groups.ts extractGroupMetadata: parses the <group> child of `result`.
// Throws WaError (with the server's code) when there is none.
[[nodiscard]] GroupMetadata extractGroupMetadata(const binary::BinaryNode& result);
// communities.ts extractCommunityMetadata: parses the <community> child.
[[nodiscard]] GroupMetadata extractCommunityMetadata(const binary::BinaryNode& result);
// <action><participant jid error?/>...</action> of a participants update
[[nodiscard]] std::vector<GroupParticipantResult> participantResults(const binary::BinaryNode& result,
                                                                     const std::string& action);
// <membership_requests_action><action><participant .../></action>
[[nodiscard]] std::vector<GroupRequestResult> membershipRequestResults(const binary::BinaryNode& result,
                                                                       const std::string& action);
// <membership_approval_requests>: each request's attributes
[[nodiscard]] std::vector<std::map<std::string, std::string>> membershipApprovalRequests(
    const binary::BinaryNode& result);
// The participant objects Baileys builds from <participant> children.
[[nodiscard]] GroupParticipant participantFromNode(const binary::BinaryNode& participant);
}  // namespace wa::utils
