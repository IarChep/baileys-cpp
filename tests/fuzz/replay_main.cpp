// Replays fuzz inputs through a target without libFuzzer: every argument is a
// file or a directory (missing directories are fine - a target may have no
// regressions yet). Files run in sorted order; a crash or sanitizer report
// fails the ctest that runs this. Lets GCC/MSVC builds keep every past crash
// as a regression test.
//
// Directory walking is POSIX opendir/readdir, not std::filesystem: MSan
// intercepts the C calls, while libstdc++'s filesystem code is not
// instrumented and reads as uninitialised memory under it.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include <filesystem>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);
extern "C" [[gnu::weak]] int LLVMFuzzerInitialize(int* argc, char*** argv);

namespace {

void collect(const std::string& path, std::vector<std::string>& files) {
#ifdef _WIN32
  namespace fs = std::filesystem;
  std::error_code ec;
  if (fs::is_directory(path, ec)) {
    for (const auto& e : fs::recursive_directory_iterator(path, ec))
      if (e.is_regular_file() && e.path().filename().string().front() != '.') files.push_back(e.path().string());
  } else if (fs::is_regular_file(path, ec)) {
    files.push_back(path);
  }
#else
  struct stat st{};
  if (stat(path.c_str(), &st) != 0) return;
  if (S_ISREG(st.st_mode)) {
    files.push_back(path);
    return;
  }
  if (!S_ISDIR(st.st_mode)) return;
  DIR* dir = opendir(path.c_str());
  if (!dir) return;
  while (const dirent* e = readdir(dir))
    if (e->d_name[0] != '.') collect(path + "/" + e->d_name, files);
  closedir(dir);
#endif
}

std::vector<uint8_t> readFile(const std::string& path) {
  std::vector<uint8_t> data;
  if (FILE* f = std::fopen(path.c_str(), "rb")) {
    uint8_t buf[4096];
    for (size_t n; (n = std::fread(buf, 1, sizeof buf, f)) > 0;) data.insert(data.end(), buf, buf + n);
    std::fclose(f);
  }
  return data;
}

}  // namespace

int main(int argc, char** argv) {
  if (LLVMFuzzerInitialize) LLVMFuzzerInitialize(&argc, &argv);
  std::vector<std::string> files;
  for (int i = 1; i < argc; ++i) collect(argv[i], files);
  std::ranges::sort(files);
  for (const auto& f : files) {
    const std::vector<uint8_t> data = readFile(f);
    // Like libFuzzer: exactly `size` bytes on the heap (ASan sees reads past
    // the end) and a non-null pointer even for an empty input.
    const auto copy = std::make_unique_for_overwrite<uint8_t[]>(data.size());
    if (!data.empty()) std::memcpy(copy.get(), data.data(), data.size());
    std::fprintf(stderr, "replay %s (%zu bytes)\n", f.c_str(), data.size());
    LLVMFuzzerTestOneInput(copy.get(), data.size());
  }
  std::fprintf(stderr, "replayed %zu inputs\n", files.size());
  return 0;
}
