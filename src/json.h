#pragma once
#include <yyjson.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <type_traits>

#include "common.h"
#include "wa_error.h"

// Thin C++ layer over yyjson (C99, used for its size and speed on mobile).
// yyjson keeps object members in document order, which the Signal records rely
// on to mirror JavaScript object iteration order.
namespace wa::json {

// ----------------------------------------------------------------- reading

// Parsed, immutable document. Values handed out stay valid while it lives.
// Reading documents (they come from the wire or from files) reports malformed data as
// error 400; the writer's failures are allocation failures (exceptions).
class Doc {
 public:
  [[nodiscard]] static Result<Doc> parse(std::string_view text);
  ~Doc();
  Doc(Doc&& other) noexcept : doc_(other.doc_) { other.doc_ = nullptr; }
  Doc(const Doc&) = delete;
  Doc& operator=(const Doc&) = delete;
  Doc& operator=(Doc&&) = delete;

  yyjson_val* root() const { return yyjson_doc_get_root(doc_); }

 private:
  explicit Doc(yyjson_doc* doc) : doc_(doc) {}
  yyjson_doc* doc_;
};

// Member lookup: nullptr when `obj` is not an object or the key is absent.
[[nodiscard]] yyjson_val* get(yyjson_val* obj, std::string_view key);
// Like get(), but an error when missing.
[[nodiscard]] Result<yyjson_val*> require(yyjson_val* obj, std::string_view key);
// True for a missing value or JSON null (JavaScript `undefined`/`null`).
[[nodiscard]] inline bool isNullish(yyjson_val* v) { return !v || yyjson_is_null(v); }

[[nodiscard]] Result<std::string> getString(yyjson_val* v);
// Serializes a parsed value back to compact JSON text.
[[nodiscard]] std::string toText(yyjson_val* v);
// A Node Buffer in any shape Baileys stores it: BufferJSON {"type":"Buffer",
// "data":"<base64>"}, Buffer.toJSON {"type":"Buffer","data":[..]}, a
// Uint8Array's {"0":..,"1":..}, a bare byte array, or a base64 string.
// Missing/null -> empty.
[[nodiscard]] Result<Bytes> getBuffer(yyjson_val* v);
[[nodiscard]] Result<int64_t> getInt(yyjson_val* v);  // any JSON number
[[nodiscard]] Result<bool> getBool(yyjson_val* v);

// f(std::string_view key, yyjson_val* value), in document order. When f returns a
// Result<void>, the walk stops at the first error and returns it.
template <class F, class R = std::invoke_result_t<F&, std::string_view, yyjson_val*>>
R forEachMember(yyjson_val* obj, F&& f) {
  if (!yyjson_is_obj(obj)) return R();
  size_t idx, max;
  yyjson_val *key, *val;
  yyjson_obj_foreach(obj, idx, max, key, val) {
    const std::string_view k(yyjson_get_str(key), yyjson_get_len(key));
    if constexpr (std::is_void_v<R>) f(k, val);
    else if (R r = f(k, val); !r) return r;
  }
  return R();
}

// f(yyjson_val* element); a Result<void> f stops at the first error, as above.
template <class F, class R = std::invoke_result_t<F&, yyjson_val*>>
R forEachElement(yyjson_val* arr, F&& f) {
  if (!yyjson_is_arr(arr)) return R();
  size_t idx, max;
  yyjson_val* val;
  yyjson_arr_foreach(arr, idx, max, val) {
    if constexpr (std::is_void_v<R>) f(val);
    else if (R r = f(val); !r) return r;
  }
  return R();
}

// ----------------------------------------------------------------- writing

// Owns a mutable document; every value it creates copies its strings.
class Writer {
 public:
  Writer();
  ~Writer();
  Writer(const Writer&) = delete;
  Writer& operator=(const Writer&) = delete;

  yyjson_mut_val* object();
  yyjson_mut_val* array();
  yyjson_mut_val* str(std::string_view s);
  yyjson_mut_val* integer(int64_t v);
  yyjson_mut_val* boolean(bool v);
  yyjson_mut_val* null();
  // Baileys BufferJSON.replacer form: {"type":"Buffer","data":"<base64>"}.
  yyjson_mut_val* buffer(const Bytes& b);
  // Deep-copies a value from a parsed document (e.g. to keep unknown fields).
  yyjson_mut_val* copy(yyjson_val* v);
  // Parses JSON text and deep-copies its root into this document.
  [[nodiscard]] Result<yyjson_mut_val*> raw(std::string_view jsonText);  // stored JSON text: may be malformed

  // Appends `key: value` (callers never repeat a key).
  void set(yyjson_mut_val* obj, std::string_view key, yyjson_mut_val* value);
  void push(yyjson_mut_val* arr, yyjson_mut_val* value);

  // Compact JSON text of `root`.
  std::string write(yyjson_mut_val* root);

  yyjson_mut_doc* raw() { return doc_; }

 private:
  yyjson_mut_doc* doc_;
};

}  // namespace wa::json
