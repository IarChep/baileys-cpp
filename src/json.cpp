#include "json.h"

#include "common.h"

#include <algorithm>
#include <cstdlib>
#include <vector>
#include <stdexcept>

namespace wa::json {

Doc::Doc(std::string_view text) {
  yyjson_read_err err;
  doc_ = yyjson_read_opts(const_cast<char*>(text.data()), text.size(), YYJSON_READ_NOFLAG,
                          nullptr, &err);
  if (!doc_)
    throw std::runtime_error(std::string("invalid JSON at byte ") + std::to_string(err.pos) +
                             ": " + err.msg);
}

Doc::~Doc() {
  if (doc_) yyjson_doc_free(doc_);
}

yyjson_val* get(yyjson_val* obj, std::string_view key) {
  if (!yyjson_is_obj(obj)) return nullptr;
  return yyjson_obj_getn(obj, key.data(), key.size());
}

yyjson_val* require(yyjson_val* obj, std::string_view key) {
  yyjson_val* v = get(obj, key);
  if (!v) throw std::runtime_error("missing JSON field '" + std::string(key) + "'");
  return v;
}

std::string getString(yyjson_val* v) {
  if (!yyjson_is_str(v)) throw std::runtime_error("expected a JSON string");
  return std::string(yyjson_get_str(v), yyjson_get_len(v));
}

int64_t getInt(yyjson_val* v) {
  if (yyjson_is_sint(v)) return yyjson_get_sint(v);
  if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
  if (yyjson_is_real(v)) return static_cast<int64_t>(yyjson_get_real(v));
  throw std::runtime_error("expected a JSON number");
}

Bytes getBuffer(yyjson_val* v) {
  if (isNullish(v)) return {};
  if (yyjson_is_str(v)) return base64Decode(getString(v));
  if (yyjson_is_arr(v)) {
    Bytes out;
    forEachElement(v, [&](yyjson_val* e) { out.push_back(static_cast<uint8_t>(getInt(e))); });
    return out;
  }
  if (yyjson_is_obj(v)) {
    if (yyjson_val* data = get(v, "data")) return getBuffer(data);
    std::vector<std::pair<long, uint8_t>> items;  // Uint8Array JSON: {"0":1,"1":2}
    forEachMember(v, [&](std::string_view k, yyjson_val* e) {
      const auto index = parseInt(k);
      if (!index) throw std::runtime_error("bad byte index: " + std::string(k));
      items.emplace_back(static_cast<long>(*index), static_cast<uint8_t>(getInt(e)));
    });
    std::sort(items.begin(), items.end());
    Bytes out;
    for (auto& item : items) out.push_back(item.second);
    return out;
  }
  throw std::runtime_error("expected a buffer in JSON");
}

std::string toText(yyjson_val* v) {
  size_t len = 0;
  char* out = yyjson_val_write(v, YYJSON_WRITE_NOFLAG, &len);
  if (!out) throw std::runtime_error("JSON write failed");
  std::string s(out, len);
  std::free(out);
  return s;
}

bool getBool(yyjson_val* v) {
  if (!yyjson_is_bool(v)) throw std::runtime_error("expected a JSON boolean");
  return yyjson_get_bool(v);
}

Writer::Writer() : doc_(yyjson_mut_doc_new(nullptr)) {
  if (!doc_) throw std::bad_alloc();
}

Writer::~Writer() { yyjson_mut_doc_free(doc_); }

yyjson_mut_val* Writer::object() { return yyjson_mut_obj(doc_); }
yyjson_mut_val* Writer::array() { return yyjson_mut_arr(doc_); }
yyjson_mut_val* Writer::str(std::string_view s) { return yyjson_mut_strncpy(doc_, s.data(), s.size()); }
yyjson_mut_val* Writer::integer(int64_t v) { return yyjson_mut_sint(doc_, v); }
yyjson_mut_val* Writer::boolean(bool v) { return yyjson_mut_bool(doc_, v); }
yyjson_mut_val* Writer::null() { return yyjson_mut_null(doc_); }

yyjson_mut_val* Writer::buffer(const Bytes& b) {
  yyjson_mut_val* o = object();
  set(o, "type", str("Buffer"));
  set(o, "data", str(base64Encode(b)));
  return o;
}

yyjson_mut_val* Writer::copy(yyjson_val* v) {
  yyjson_mut_val* out = yyjson_val_mut_copy(doc_, v);
  if (!out) throw std::runtime_error("JSON copy failed");
  return out;
}

yyjson_mut_val* Writer::raw(std::string_view jsonText) {
  Doc d(jsonText);
  return copy(d.root());
}

void Writer::set(yyjson_mut_val* obj, std::string_view key, yyjson_mut_val* value) {
  if (!yyjson_mut_obj_add(obj, str(key), value)) throw std::runtime_error("JSON object add failed");
}

void Writer::push(yyjson_mut_val* arr, yyjson_mut_val* value) {
  if (!yyjson_mut_arr_append(arr, value)) throw std::runtime_error("JSON array append failed");
}

std::string Writer::write(yyjson_mut_val* root) {
  yyjson_mut_doc_set_root(doc_, root);
  size_t len = 0;
  char* out = yyjson_mut_write(doc_, YYJSON_WRITE_NOFLAG, &len);
  if (!out) throw std::runtime_error("JSON write failed");
  std::string s(out, len);
  std::free(out);
  return s;
}

}  // namespace wa::json
