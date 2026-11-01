// Deliberately broken code, one bug per mode. ctest runs each mode and passes
// only if the matching sanitizer reports it (tests/CMakeLists.txt), which
// proves that BAILEYS_SANITIZE actually instruments the build.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

int integerCanary(unsigned value);  // sanitizer_canary_integer.cpp (integer-checked TU)

namespace {

// Opaque to the optimizer, so the bugs below are not folded away.
volatile int gSink;
int opaque(int v) {
  gSink = v;
  return gSink;
}

int heapOverflow() {
  auto* p = static_cast<char*>(std::malloc(8));
  std::memset(p, 0, 8);
  int v = p[opaque(8)];  // one past the end
  std::free(p);
  return v;
}

int signedOverflow() { return opaque(0x7fffffff) + opaque(1); }

int floatCast() {
  volatile float big = 1e20f;
  return static_cast<int>(big);
}

int race() {
  int shared = 0;  // plain int written by two threads
  std::thread a([&] {
    for (int i = 0; i < 100000; ++i) ++shared;
  });
  std::thread b([&] {
    for (int i = 0; i < 100000; ++i) ++shared;
  });
  a.join();
  b.join();
  return shared;
}

int uninit() {
  auto* p = static_cast<int*>(std::malloc(sizeof(int)));
  int v = *p ? 1 : 2;  // branch on uninitialised memory
  std::free(p);
  return v;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) return 2;
  const char* mode = argv[1];
  int r = 0;
  if (!std::strcmp(mode, "heap-overflow")) r = heapOverflow();
  else if (!std::strcmp(mode, "signed-overflow")) r = signedOverflow();
  else if (!std::strcmp(mode, "float-cast")) r = floatCast();
  else if (!std::strcmp(mode, "unsigned-wrap")) r = integerCanary(static_cast<unsigned>(opaque(-1)));
  else if (!std::strcmp(mode, "race")) r = race();
  else if (!std::strcmp(mode, "uninit")) r = uninit();
  else return 2;
  std::printf("canary %s survived (%d)\n", mode, r);
  return 0;
}
