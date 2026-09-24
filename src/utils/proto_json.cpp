#include "utils/proto_json.h"

#include <google/protobuf/util/json_util.h>

namespace wa::utils {

std::string protoToJson(const google::protobuf::Message& msg) {
  std::string out;
  google::protobuf::util::JsonPrintOptions opts;
  opts.preserve_proto_field_names = false;
  (void)google::protobuf::util::MessageToJsonString(msg, &out, opts);
  return out;
}

bool protoFromJson(std::string_view json, google::protobuf::Message* msg) {
  google::protobuf::util::JsonParseOptions opts;
  opts.ignore_unknown_fields = true;
  return google::protobuf::util::JsonStringToMessage(std::string(json), msg, opts).ok();
}

}  // namespace wa::utils
