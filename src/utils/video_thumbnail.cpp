#include "utils/video_thumbnail.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <thread>

#include "logger.h"
#include "utils/image.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace wa::utils {

namespace {

namespace fs = std::filesystem;
constexpr int kProcessTimeoutMs = 30'000;

fs::path uniqueTempPath(const std::string& stem, const std::string& extension) {
  static std::atomic<unsigned> counter{0};
  static const unsigned seed = std::random_device{}();
  std::error_code ec;
  fs::path dir = fs::temp_directory_path(ec);
  if (ec) dir = ".";
  char name[96];
  std::snprintf(name, sizeof name, "%s-%08x-%u", stem.c_str(), seed, counter.fetch_add(1));
  return dir / (name + extension);
}

// ---------------------------------------------------------------- process

#ifdef _WIN32
std::wstring widen(const std::string& s) {
  if (s.empty()) return {};
  const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
  std::wstring w(static_cast<size_t>(n), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
  return w;
}

// Command-line quoting as the MSVC runtime parses it.
std::wstring quoteArg(const std::wstring& a) {
  if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
  std::wstring q = L"\"";
  size_t backslashes = 0;
  for (wchar_t c : a) {
    if (c == L'\\') {
      ++backslashes;
    } else if (c == L'"') {
      q.append(backslashes * 2 + 1, L'\\');
      q += c;
      backslashes = 0;
    } else {
      q.append(backslashes, L'\\');
      q += c;
      backslashes = 0;
    }
  }
  q.append(backslashes * 2, L'\\');
  return q + L"\"";
}

// Runs argv[0] (searched in PATH) with output discarded; true on exit code 0.
bool runQuiet(const std::vector<std::wstring>& argv) {
  std::wstring cmd;
  for (const auto& a : argv) cmd += (cmd.empty() ? L"" : L" ") + quoteArg(a);
  SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
  HANDLE nul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                           OPEN_EXISTING, 0, nullptr);
  STARTUPINFOW si{};
  si.cb = sizeof si;
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdInput = si.hStdOutput = si.hStdError = nul;
  PROCESS_INFORMATION pi{};
  const BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si,
                                 &pi);
  if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
  if (!ok) return false;
  DWORD code = 1;
  if (WaitForSingleObject(pi.hProcess, kProcessTimeoutMs) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
  else TerminateProcess(pi.hProcess, 1);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return code == 0;
}
#else
// Runs argv[0] (searched in PATH) with output discarded; true on exit code 0.
// Killed after kProcessTimeoutMs.
bool runQuiet(const std::vector<std::string>& args) {
  std::vector<std::string> copy = args;
  std::vector<char*> argv;
  for (auto& a : copy) argv.push_back(a.data());
  argv.push_back(nullptr);
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
  posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
  pid_t pid = 0;
  const int rc = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  if (rc != 0) return false;
  int status = 0;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kProcessTimeoutMs);
  for (;;) {
    const pid_t r = waitpid(pid, &status, WNOHANG);
    if (r == pid) break;
    if (r < 0 && errno != EINTR) return false;
    if (std::chrono::steady_clock::now() >= deadline) {
      kill(pid, SIGKILL);
      waitpid(pid, &status, 0);
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
#endif

// ---------------------------------------------------------------- ffmpeg

class FfmpegThumbnailer final : public VideoThumbnailer {
 public:
  explicit FfmpegThumbnailer(std::string exe) : exe_(exe.empty() ? "ffmpeg" : std::move(exe)) {}

  std::optional<Bytes> thumbnail(const VideoSource& video, int width) override {
    VideoFile in(video);
    const fs::path out = uniqueTempPath("baileys-thumb", ".jpg");
    struct Remove {
      fs::path p;
      ~Remove() {
        std::error_code ec;
        fs::remove(p, ec);
      }
    } removeOut{out};
    const std::string scale = "scale=" + std::to_string(width) + ":-1";
#ifdef _WIN32
    const bool ok = runQuiet({widen(exe_), L"-ss", L"00:00:00", L"-i", fs::path(in.path()).wstring(), L"-y", L"-vf",
                              widen(scale), L"-vframes", L"1", L"-f", L"image2", out.wstring()});
#else
    const bool ok = runQuiet(
        {exe_, "-ss", "00:00:00", "-i", in.path(), "-y", "-vf", scale, "-vframes", "1", "-f", "image2", out.string()});
#endif
    if (!ok) {
      log::debug("could not generate video thumb: " + exe_ + " failed or is missing");
      return std::nullopt;
    }
    std::ifstream f(out, std::ios::binary);
    Bytes jpeg((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (jpeg.empty()) return std::nullopt;
    return jpeg;
  }

 private:
  std::string exe_;
};

class FunctionThumbnailer final : public VideoThumbnailer {
 public:
  explicit FunctionThumbnailer(std::function<std::optional<Bytes>(const VideoSource&, int)> fn) : fn_(std::move(fn)) {}
  std::optional<Bytes> thumbnail(const VideoSource& video, int width) override {
    return fn_ ? fn_(video, width) : std::nullopt;
  }

 private:
  std::function<std::optional<Bytes>(const VideoSource&, int)> fn_;
};

class FallbackThumbnailer final : public VideoThumbnailer {
 public:
  explicit FallbackThumbnailer(std::vector<std::shared_ptr<VideoThumbnailer>> chain) : chain_(std::move(chain)) {}
  std::optional<Bytes> thumbnail(const VideoSource& video, int width) override {
    for (const auto& t : chain_) {
      try {
        if (auto jpeg = t->thumbnail(video, width)) return jpeg;
      } catch (const std::exception& e) {
        log::debug(std::string("video thumbnailer failed: ") + e.what());
      }
    }
    return std::nullopt;
  }

 private:
  std::vector<std::shared_ptr<VideoThumbnailer>> chain_;
};

}  // namespace

// ------------------------------------------------------------------ public

VideoFile::VideoFile(const VideoSource& source, const std::string& extension) {
  if (!source.filePath.empty()) {
    path_ = source.filePath;
    return;
  }
  const fs::path p = uniqueTempPath("baileys-video", extension);
  std::ofstream f(p, std::ios::binary);
  f.write(reinterpret_cast<const char*>(source.data.data()), static_cast<std::streamsize>(source.data.size()));
  if (!f) {
    std::error_code ec;
    fs::remove(p, ec);
    throw std::runtime_error("cannot write a temporary video file in " + p.parent_path().string());
  }
  path_ = p.string();
  temporary_ = true;
}

VideoFile::~VideoFile() {
  if (!temporary_) return;
  std::error_code ec;
  fs::remove(path_, ec);
}

std::shared_ptr<VideoThumbnailer> makeVideoThumbnailer(
    std::function<std::optional<Bytes>(const VideoSource& video, int width)> fn) {
  return std::make_shared<FunctionThumbnailer>(std::move(fn));
}

std::shared_ptr<VideoThumbnailer> makeFallbackVideoThumbnailer(std::vector<std::shared_ptr<VideoThumbnailer>> chain) {
  std::vector<std::shared_ptr<VideoThumbnailer>> present;
  for (auto& t : chain)
    if (t) present.push_back(std::move(t));
  return std::make_shared<FallbackThumbnailer>(std::move(present));
}

std::shared_ptr<VideoThumbnailer> makeFfmpegVideoThumbnailer(std::string executable) {
  return std::make_shared<FfmpegThumbnailer>(std::move(executable));
}

#ifndef BAILEYS_HAS_GSTREAMER
std::shared_ptr<VideoThumbnailer> makeGStreamerVideoThumbnailer() { return nullptr; }
#endif
#ifndef _WIN32
std::shared_ptr<VideoThumbnailer> makeMediaFoundationVideoThumbnailer() { return nullptr; }
#endif

std::shared_ptr<VideoThumbnailer> defaultVideoThumbnailer() {
  static const std::shared_ptr<VideoThumbnailer> instance = makeFallbackVideoThumbnailer(
      {makeMediaFoundationVideoThumbnailer(), makeGStreamerVideoThumbnailer(), makeFfmpegVideoThumbnailer()});
  return instance;
}

std::optional<Bytes> extractVideoThumb(const Bytes& video, int width, const std::string& ffmpegPath) {
  try {
    return FfmpegThumbnailer(ffmpegPath).thumbnail(VideoSource{video, ""}, width);
  } catch (const std::exception& e) {
    log::debug(std::string("could not generate video thumb: ") + e.what());
    return std::nullopt;
  }
}

}  // namespace wa::utils
