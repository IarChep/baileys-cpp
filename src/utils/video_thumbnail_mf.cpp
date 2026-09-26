// VideoThumbnailer on Windows Media Foundation: an IMFSourceReader over the
// bytes in memory, video processing on so it can hand out RGB32, the first
// decoded sample is the frame. Built on Windows only.
#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
// (windows.h first)
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <shlwapi.h>

#include <mutex>
#include <utility>

#include "logger.h"
#include "utils/video_thumbnail.h"

// Windows 7+, declared by the Windows SDK's mfidl.h but not by MinGW's
// (the same declaration, so it also compiles against the SDK).
extern "C" HRESULT STDAPICALLTYPE MFCreateMFByteStreamOnStream(IStream* pStream, IMFByteStream** ppByteStream);

namespace wa::utils {

namespace {

template <class T>
struct Com {
  T* p = nullptr;
  Com() = default;
  ~Com() {
    if (p) p->Release();
  }
  Com(const Com&) = delete;
  Com& operator=(const Com&) = delete;
  T** out() { return &p; }
  T* operator->() const { return p; }
};

bool startupOnce() {
  static std::once_flag once;
  static bool ok = false;
  std::call_once(once, [] { ok = SUCCEEDED(MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET)); });
  return ok;
}

class MediaFoundationThumbnailer final : public VideoThumbnailer {
 public:
  std::optional<Bytes> thumbnail(const VideoSource& video, int width) override {
    // COM on this thread (sending threads are the application's); undone
    // only if we were the ones who initialized it
    const HRESULT co = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const ScopeExit uninit([initialized = SUCCEEDED(co)] {
      if (initialized) CoUninitialize();
    });
    if (!startupOnce()) return std::nullopt;
    try {
      return run(video, width);
    } catch (const std::exception& e) {
      log::debug(std::string("Media Foundation thumbnail: ") + e.what());
      return std::nullopt;
    }
  }

 private:
  static std::optional<Bytes> run(const VideoSource& video, int width) {
    Com<IStream> stream;
    stream.p = SHCreateMemStream(video.data.data(), static_cast<UINT>(video.data.size()));
    if (!stream.p) return std::nullopt;
    Com<IMFByteStream> bytes;
    if (FAILED(MFCreateMFByteStreamOnStream(stream.p, bytes.out()))) return std::nullopt;

    Com<IMFAttributes> attrs;
    if (FAILED(MFCreateAttributes(attrs.out(), 1))) return std::nullopt;
    attrs->SetUINT32(MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, TRUE);  // YUV -> RGB32 in the reader
    Com<IMFSourceReader> reader;
    if (FAILED(MFCreateSourceReaderFromByteStream(bytes.p, attrs.p, reader.out()))) return std::nullopt;

    const DWORD videoStream = static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM);
    reader->SetStreamSelection(static_cast<DWORD>(MF_SOURCE_READER_ALL_STREAMS), FALSE);
    if (FAILED(reader->SetStreamSelection(videoStream, TRUE))) return std::nullopt;
    // RGB32 through the reader's video processor; failing that (no
    // converter for this decoder), the decoder's own NV12 or I420.
    RawFrame::Format format = RawFrame::Format::BGRX;
    bool typed = false;
    for (const auto& [subtype, f] : {std::pair{MFVideoFormat_RGB32, RawFrame::Format::BGRX},
                                     std::pair{MFVideoFormat_NV12, RawFrame::Format::NV12},
                                     std::pair{MFVideoFormat_I420, RawFrame::Format::I420}}) {
      Com<IMFMediaType> want;
      if (FAILED(MFCreateMediaType(want.out()))) return std::nullopt;
      want->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
      want->SetGUID(MF_MT_SUBTYPE, subtype);
      if (SUCCEEDED(reader->SetCurrentMediaType(videoStream, nullptr, want.p))) {
        format = f;
        typed = true;
        break;
      }
    }
    if (!typed) return std::nullopt;

    for (int attempt = 0; attempt < 64; ++attempt) {  // skip stream ticks / gaps
      DWORD index = 0, flags = 0;
      LONGLONG ts = 0;
      Com<IMFSample> sample;
      if (FAILED(reader->ReadSample(videoStream, 0, &index, &flags, &ts, sample.out()))) return std::nullopt;
      if (flags & (MF_SOURCE_READERF_ENDOFSTREAM | MF_SOURCE_READERF_ERROR)) return std::nullopt;
      if (!sample.p) continue;
      // the size is known for sure once a sample is out (it may change on
      // the first one: MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED)
      Com<IMFMediaType> got;
      if (FAILED(reader->GetCurrentMediaType(videoStream, got.out()))) return std::nullopt;
      UINT32 w = 0, h = 0;
      if (FAILED(MFGetAttributeSize(got.p, MF_MT_FRAME_SIZE, &w, &h)) || !w || !h) return std::nullopt;
      const bool packed = format == RawFrame::Format::BGRX;
      LONG stride = static_cast<LONG>(packed ? w * 4 : w);
      UINT32 defaultStride = 0;
      if (SUCCEEDED(got->GetUINT32(MF_MT_DEFAULT_STRIDE, &defaultStride))) stride = static_cast<LONG>(defaultStride);

      Com<IMFMediaBuffer> buffer;
      if (FAILED(sample->ConvertToContiguousBuffer(buffer.out()))) return std::nullopt;
      BYTE* data = nullptr;
      DWORD maxLen = 0, len = 0;
      if (FAILED(buffer->Lock(&data, &maxLen, &len))) return std::nullopt;
      const size_t rowBytes = static_cast<size_t>(stride < 0 ? -stride : stride);
      std::optional<Bytes> jpeg;
      RawFrame frame;
      frame.width = static_cast<int>(w);
      frame.height = static_cast<int>(h);
      frame.format = format;
      if (packed) {
        // RGB32 = B, G, R, unused; a negative stride means bottom-up rows
        frame.pixels = stride < 0 ? data + rowBytes * (h - 1) : data;
        frame.stride = stride;
        if (rowBytes * h <= len) jpeg = jpegThumbnailFromPixels(frame, width);
      } else if (rowBytes && rowBytes * h * 3 / 2 <= len) {
        // decoders pad the Y plane's height (1080 -> 1088): chroma follows
        // the allocated rows, which the buffer size tells
        const size_t allocRows = len * 2 / (rowBytes * 3);
        frame.pixels = data;
        frame.stride = static_cast<int>(rowBytes);
        frame.u = data + rowBytes * allocRows;
        if (format == RawFrame::Format::I420) frame.v = frame.u + (rowBytes / 2) * (allocRows / 2);
        jpeg = jpegThumbnailFromPixels(frame, width);
      }
      buffer->Unlock();
      return jpeg;
    }
    return std::nullopt;
  }
};

}  // namespace

std::shared_ptr<VideoThumbnailer> makeMediaFoundationVideoThumbnailer() {
  return std::make_shared<MediaFoundationThumbnailer>();
}

}  // namespace wa::utils

#endif  // _WIN32
