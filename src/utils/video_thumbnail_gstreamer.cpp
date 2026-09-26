// VideoThumbnailer on GStreamer (BAILEYS_WITH_GSTREAMER): playbin decodes
// the file with whatever plugins the system has (gst-libav, openh264,
// VA-API, v4l2 hardware decoders, ...), video only, into an appsink that
// asks for RGB; the preroll sample is the first frame.
#include <gst/app/gstappsink.h>
#include <gst/gst.h>
#include <gst/video/video.h>

#include <mutex>

#include "logger.h"
#include "utils/video_thumbnail.h"

namespace wa::utils {

namespace {

constexpr GstClockTime kPrerollTimeout = 15 * GST_SECOND;
constexpr guint kPlayFlagVideo = 1 << 0;  // GstPlayFlags: video, no audio/subtitles

template <class T>
struct GstPtr {
  T* p = nullptr;
  explicit GstPtr(T* ptr) : p(ptr) {}
  ~GstPtr() {
    if (p) gst_object_unref(p);
  }
  GstPtr(const GstPtr&) = delete;
  GstPtr& operator=(const GstPtr&) = delete;
};

class GStreamerThumbnailer final : public VideoThumbnailer {
 public:
  std::optional<Bytes> thumbnail(const VideoSource& video, int width) override {
    if (!initialized()) return std::nullopt;
    VideoFile file(video);
    GError* err = nullptr;
    gchar* uri = gst_filename_to_uri(file.path().c_str(), &err);
    if (!uri) {
      log::debug(std::string("GStreamer thumbnail: bad path: ") + (err ? err->message : ""));
      if (err) g_error_free(err);
      return std::nullopt;
    }
    GstPtr<GstElement> pipeline{gst_element_factory_make("playbin", nullptr)};
    GstElement* sink = gst_element_factory_make("appsink", nullptr);
    GstElement* audio = gst_element_factory_make("fakesink", nullptr);
    if (!pipeline.p || !sink || !audio) {
      g_free(uri);
      if (sink) gst_object_unref(sink);
      if (audio) gst_object_unref(audio);
      log::debug("GStreamer thumbnail: playbin/appsink missing (gst-plugins-base)");
      return std::nullopt;
    }
    GstCaps* caps = gst_caps_new_simple("video/x-raw", "format", G_TYPE_STRING, "RGB", "pixel-aspect-ratio",
                                        GST_TYPE_FRACTION, 1, 1, nullptr);
    g_object_set(sink, "caps", caps, "sync", FALSE, "max-buffers", 1u, "drop", TRUE, nullptr);
    gst_caps_unref(caps);
    // playbin owns the sinks from here on
    g_object_set(pipeline.p, "uri", uri, "video-sink", sink, "audio-sink", audio, "flags", kPlayFlagVideo, nullptr);
    g_free(uri);

    std::optional<Bytes> result;
    if (gst_element_set_state(pipeline.p, GST_STATE_PAUSED) != GST_STATE_CHANGE_FAILURE &&
        gst_element_get_state(pipeline.p, nullptr, nullptr, kPrerollTimeout) == GST_STATE_CHANGE_SUCCESS) {
      if (GstSample* sample = gst_app_sink_try_pull_preroll(GST_APP_SINK(sink), kPrerollTimeout)) {
        result = encode(sample, width);
        gst_sample_unref(sample);
      }
    } else {
      logBusError(pipeline.p);
    }
    gst_element_set_state(pipeline.p, GST_STATE_NULL);
    return result;
  }

 private:
  static bool initialized() {
    static std::once_flag once;
    static bool ok = false;
    std::call_once(once, [] {
      GError* err = nullptr;
      ok = gst_init_check(nullptr, nullptr, &err);
      if (!ok) log::warn(std::string("GStreamer init failed: ") + (err ? err->message : "?"));
      if (err) g_error_free(err);
    });
    return ok;
  }

  static std::optional<Bytes> encode(GstSample* sample, int width) {
    GstVideoInfo info;
    if (!gst_video_info_from_caps(&info, gst_sample_get_caps(sample))) return std::nullopt;
    GstBuffer* buffer = gst_sample_get_buffer(sample);
    GstMapInfo map;
    if (!buffer || !gst_buffer_map(buffer, &map, GST_MAP_READ)) return std::nullopt;
    RawFrame frame;
    frame.pixels = map.data;
    frame.width = GST_VIDEO_INFO_WIDTH(&info);
    frame.height = GST_VIDEO_INFO_HEIGHT(&info);
    frame.stride = GST_VIDEO_INFO_PLANE_STRIDE(&info, 0);
    frame.format = RawFrame::Format::RGB;
    std::optional<Bytes> jpeg;
    try {
      jpeg = jpegThumbnailFromPixels(frame, width);
    } catch (const std::exception& e) {
      log::debug(std::string("GStreamer thumbnail: ") + e.what());
    }
    gst_buffer_unmap(buffer, &map);
    return jpeg;
  }

  static void logBusError(GstElement* pipeline) {
    GstPtr<GstBus> bus{gst_element_get_bus(pipeline)};
    GstMessage* msg = bus.p ? gst_bus_pop_filtered(bus.p, GST_MESSAGE_ERROR) : nullptr;
    if (!msg) {
      log::debug("GStreamer thumbnail: no frame (timeout)");
      return;
    }
    GError* err = nullptr;
    gst_message_parse_error(msg, &err, nullptr);
    log::debug(std::string("GStreamer thumbnail: ") + (err ? err->message : "error"));
    if (err) g_error_free(err);
    gst_message_unref(msg);
  }
};

}  // namespace

std::shared_ptr<VideoThumbnailer> makeGStreamerVideoThumbnailer() { return std::make_shared<GStreamerThumbnailer>(); }

}  // namespace wa::utils
