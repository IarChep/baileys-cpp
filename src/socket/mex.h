#pragma once
#include <string>

// Types/Mex.ts: GraphQL ("w:mex") query ids and response paths.
namespace wa::socket::mex {

namespace QueryIds {
inline constexpr const char* Create = "8823471724422422";
inline constexpr const char* UpdateMetadata = "24250201037901610";
inline constexpr const char* Metadata = "6563316087068696";
inline constexpr const char* Subscribers = "9783111038412085";
inline constexpr const char* Follow = "24404358912487870";
inline constexpr const char* Unfollow = "9767147403369991";
inline constexpr const char* Mute = "29766401636284406";
inline constexpr const char* Unmute = "9864994326891137";
inline constexpr const char* AdminCount = "7130823597031706";
inline constexpr const char* ChangeOwner = "7341777602580933";
inline constexpr const char* Demote = "6551828931592903";
inline constexpr const char* Delete = "30062808666639665";
inline constexpr const char* ReachoutTimelock = "23983697327930364";
inline constexpr const char* MessageCappingInfo = "24503548349331633";
}  // namespace QueryIds

namespace XWAPaths {
inline constexpr const char* NewsletterCreate = "xwa2_newsletter_create";
inline constexpr const char* NewsletterSubscribers = "xwa2_newsletter_subscribers";
inline constexpr const char* NewsletterView = "xwa2_newsletter_view";
inline constexpr const char* NewsletterMetadata = "xwa2_newsletter";
inline constexpr const char* NewsletterAdminCount = "xwa2_newsletter_admin";
inline constexpr const char* NewsletterMuteV2 = "xwa2_newsletter_mute_v2";
inline constexpr const char* NewsletterUnmuteV2 = "xwa2_newsletter_unmute_v2";
inline constexpr const char* NewsletterFollow = "xwa2_newsletter_follow";
inline constexpr const char* NewsletterUnfollow = "xwa2_newsletter_unfollow";
inline constexpr const char* NewsletterJoinV2 = "xwa2_newsletter_join_v2";
inline constexpr const char* NewsletterLeaveV2 = "xwa2_newsletter_leave_v2";
inline constexpr const char* NewsletterChangeOwner = "xwa2_newsletter_change_owner";
inline constexpr const char* NewsletterDemote = "xwa2_newsletter_demote";
inline constexpr const char* NewsletterDeleteV2 = "xwa2_newsletter_delete_v2";
inline constexpr const char* FetchAccountReachoutTimelock = "xwa2_fetch_account_reachout_timelock";
inline constexpr const char* MessageCappingInfo = "xwa2_message_capping_info";
}  // namespace XWAPaths

}  // namespace wa::socket::mex
