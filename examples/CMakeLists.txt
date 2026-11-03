# Example programs for libbaileys-cpp. Each links the library plus the small
# example_common helper (flags, QR / pairing-code login, reconnect loop).
add_library(example_common STATIC common/example.cpp)
target_include_directories(example_common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(example_common PUBLIC baileys::baileys-cpp PRIVATE qrcodegen)

foreach(example
    quickstart        # minimal: QR login, print messages, ping -> pong
    demo              # everything printed; --echo --download --groups
    echo_bot          # answers every message with a copy of itself
    command_bot       # !ping !poll !location !edit ... and poll vote tallies
    send_message      # one message (text/media/voice/location/poll/link) and exit
    media_downloader  # saves incoming media, streaming
    old_media         # media of old chats: history sync / archive, phone re-upload
    group_manager     # create/list/add/remove/promote/invite/settings
    history_dump      # history sync + events to JSON Lines (ev.process batches)
    presence_watch    # online / typing / last seen of contacts
    channels          # newsletters: info/follow/messages/react/create
    chat_tools        # archive/pin/mute/read/block (app-state sync)
    business_catalog  # business profile, catalog pages, add a product
    profile           # name/about/picture/privacy
    call_bot)         # voice calls: answer or dial, play a WAV, record the peer
  add_executable(${example} ${example}.cpp)
  target_link_libraries(${example} PRIVATE example_common)
endforeach()

# Warnings on every target of this directory
get_property(_baileys_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_t IN LISTS _baileys_targets)
  baileys_set_warnings(${_t})
endforeach()
