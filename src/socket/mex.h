#pragma once
#include <string>

// Types/Mex.ts: GraphQL ("w:mex") query ids and response paths.
namespace wa::socket::mex {

namespace QueryIds {
inline constexpr const char* CREATE = "8823471724422422";
inline constexpr const char* UPDATE_METADATA = "24250201037901610";
inline constexpr const char* METADATA = "6563316087068696";
inline constexpr const char* SUBSCRIBERS = "9783111038412085";
inline constexpr const char* FOLLOW = "24404358912487870";
inline constexpr const char* UNFOLLOW = "9767147403369991";
inline constexpr const char* MUTE = "29766401636284406";
inline constexpr const char* UNMUTE = "9864994326891137";
inline constexpr const char* ADMIN_COUNT = "7130823597031706";
inline constexpr const char* CHANGE_OWNER = "7341777602580933";
inline constexpr const char* DEMOTE = "6551828931592903";
inline constexpr const char* DELETE = "30062808666639665";
inline constexpr const char* REACHOUT_TIMELOCK = "23983697327930364";
inline constexpr const char* MESSAGE_CAPPING_INFO = "24503548349331633";
}  // namespace QueryIds

namespace XWAPaths {
inline constexpr const char* newsletter_create = "xwa2_newsletter_create";
inline constexpr const char* newsletter_subscribers = "xwa2_newsletter_subscribers";
inline constexpr const char* newsletter_view = "xwa2_newsletter_view";
inline constexpr const char* newsletter_metadata = "xwa2_newsletter";
inline constexpr const char* newsletter_admin_count = "xwa2_newsletter_admin";
inline constexpr const char* newsletter_mute_v2 = "xwa2_newsletter_mute_v2";
inline constexpr const char* newsletter_unmute_v2 = "xwa2_newsletter_unmute_v2";
inline constexpr const char* newsletter_follow = "xwa2_newsletter_follow";
inline constexpr const char* newsletter_unfollow = "xwa2_newsletter_unfollow";
inline constexpr const char* newsletter_join_v2 = "xwa2_newsletter_join_v2";
inline constexpr const char* newsletter_leave_v2 = "xwa2_newsletter_leave_v2";
inline constexpr const char* newsletter_change_owner = "xwa2_newsletter_change_owner";
inline constexpr const char* newsletter_demote = "xwa2_newsletter_demote";
inline constexpr const char* newsletter_delete_v2 = "xwa2_newsletter_delete_v2";
inline constexpr const char* fetch_account_reachout_timelock = "xwa2_fetch_account_reachout_timelock";
inline constexpr const char* message_capping_info = "xwa2_message_capping_info";
}  // namespace XWAPaths

}  // namespace wa::socket::mex
