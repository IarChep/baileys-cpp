#pragma once
#include <string>

#include "binary/node.h"
#include "signal/repository.h"
#include "types/message.h"

// Port of Baileys/src/Utils/decode-wa-message.ts and Utils/stanza-ack.ts.
namespace wa::utils {

inline constexpr const char* kNoMessageFoundErrorText = "Message absent from node";
inline constexpr const char* kMissingKeysErrorText = "Key used already or never filled";
inline constexpr const char* kAccountRestrictedText = "Your account has been restricted";

// NACK reason codes we send to the server (client -> server).
namespace NackReason {
inline constexpr int SenderReachoutTimelocked = 463;
inline constexpr int ParsingError = 487;
inline constexpr int UnrecognizedStanza = 488;
inline constexpr int UnrecognizedStanzaClass = 489;
inline constexpr int UnrecognizedStanzaType = 490;
inline constexpr int InvalidProtobuf = 491;
inline constexpr int InvalidHostedCompanionStanza = 493;
inline constexpr int MissingMessageSecret = 495;
inline constexpr int SignalErrorOldCounter = 496;
inline constexpr int MessageDeletedOnPeer = 499;
inline constexpr int UnhandledError = 500;
inline constexpr int UnsupportedAdminRevoke = 550;
inline constexpr int UnsupportedLIDGroup = 551;
inline constexpr int DBOperationFailed = 552;
}  // namespace NackReason

// Server error codes in <ack error=..> (server -> client).
namespace ServerErrorCode {
inline constexpr const char* MessageAccountRestriction = "463";
inline constexpr const char* SmaxInvalid = "479";
}  // namespace ServerErrorCode

struct AddressingContext {
  std::string addressingMode;  // "lid" | "pn"
  std::string senderAlt;
  std::string recipientAlt;
};
[[nodiscard]] AddressingContext extractAddressingContext(const binary::BinaryNode& stanza);

struct DecodedMessage {
  WAMessage fullMessage;
  std::string author;
  std::string sender;  // the chat for groups/broadcasts, else the author
};
// decodeMessageNode: parses (does not decrypt) a <message> stanza. Throws
// WaError on malformed stanzas.
[[nodiscard]] DecodedMessage decodeMessageNode(const binary::BinaryNode& stanza, const std::string& meId,
                                               const std::string& meLid);

[[nodiscard]] std::string getDecryptionJid(const std::string& sender, signal::SignalRepository& repository);

// The `decrypt()` half of decryptMessageNode: decrypts every <enc>/<plaintext>
// child into decoded.fullMessage (message, or a CIPHERTEXT stub with the error
// text as the first stub parameter).
void decryptMessageNode(const binary::BinaryNode& stanza, DecodedMessage& decoded,
                        signal::SignalRepository& repository);

// stanza-ack.ts buildAckStanza.
[[nodiscard]] binary::BinaryNode buildAckStanza(const binary::BinaryNode& node, int errorCode = 0,
                                                const std::string& meId = "");

}  // namespace wa::utils
