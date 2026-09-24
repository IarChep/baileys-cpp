// Socket/mex.ts executeWMexQuery, plus the socket.ts calls built on it.
#include "socket/mex.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "json.h"
#include "socket/socket.h"
#include "wa_error.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::node;

std::string WASocket::executeWMexQuery(const std::string& variablesJson, const std::string& queryId,
                                       const std::string& dataPath) {
  const std::string body = "{\"variables\":" + variablesJson + "}";
  const BinaryNode result = query(node(
      "iq", {{"id", generateMessageTag()}, {"type", "get"}, {"to", binary::S_WHATSAPP_NET}, {"xmlns", "w:mex"}},
      std::vector<BinaryNode>{node("query", {{"query_id", queryId}}, Bytes(body.begin(), body.end()))}));
  const BinaryNode* child = binary::getChild(result, "result");
  const Bytes* content = child ? std::get_if<Bytes>(&child->content) : nullptr;
  if (content && !content->empty()) {
    const json::Doc doc(std::string_view(reinterpret_cast<const char*>(content->data()), content->size()));
    yyjson_val* errors = json::get(doc.root(), "errors");
    if (yyjson_is_arr(errors) && yyjson_arr_size(errors) > 0) {
      std::string messages;
      json::forEachElement(errors, [&](yyjson_val* e) {
        yyjson_val* m = json::get(e, "message");
        messages += (messages.empty() ? "" : ", ") + (yyjson_is_str(m) && yyjson_get_len(m) ? json::getString(m)
                                                                                           : std::string("Unknown error"));
      });
      int code = 400;
      yyjson_val* ec = json::get(json::get(yyjson_arr_get_first(errors), "extensions"), "error_code");
      if (yyjson_is_num(ec) && json::getInt(ec)) code = static_cast<int>(json::getInt(ec));
      throw WaError("GraphQL server error: " + messages, code);
    }
    yyjson_val* data = json::get(doc.root(), "data");
    yyjson_val* response = dataPath.empty() ? data : json::get(data, dataPath);
    if (response) {  // present, even if null
      return json::toText(response);
    }
  }
  std::string action = dataPath.rfind("xwa2_", 0) == 0 ? dataPath.substr(5) : dataPath;
  for (char& ch : action)
    if (ch == '_') ch = ' ';
  throw WaError("Failed to " + action + ", unexpected response structure.", 400);
}

ConnectionUpdate::ReachoutTimelock WASocket::fetchAccountReachoutTimelock() {
  const std::string raw = executeWMexQuery("{}", mex::QueryIds::REACHOUT_TIMELOCK,
                                           mex::XWAPaths::fetch_account_reachout_timelock);
  const json::Doc doc(raw);
  ConnectionUpdate::ReachoutTimelock t;
  t.enforcementType = "DEFAULT";
  yyjson_val* r = doc.root();
  if (yyjson_val* a = json::get(r, "is_active"); yyjson_is_bool(a)) t.isActive = yyjson_get_bool(a);
  if (yyjson_val* e = json::get(r, "time_enforcement_ends"); yyjson_is_str(e)) {
    const std::string s = json::getString(e);
    try {
      if (!s.empty() && s != "0") t.timeEnforcementEndsMs = std::stoll(s) * 1000;
    } catch (...) {
    }
  }
  if (yyjson_val* et = json::get(r, "enforcement_type"); yyjson_is_str(et)) t.enforcementType = json::getString(et);
  ConnectionUpdate u;
  u.reachoutTimeLock = t;
  ev.emit(u);
  return t;
}

std::string WASocket::fetchNewChatMessageCap() {
  return executeWMexQuery(R"({"input":{"type":"INDIVIDUAL_NEW_CHAT_MSG"}})", mex::QueryIds::MESSAGE_CAPPING_INFO,
                          mex::XWAPaths::message_capping_info);
}

}  // namespace wa::socket
