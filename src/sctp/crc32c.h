#pragma once
// CRC32C (Castagnoli), the SCTP checksum (RFC 9260 Appendix A). crc32c()
// uses the CPU's CRC32C instruction where there is one (SSE 4.2, ARMv8 CRC),
// chosen once at run time, else slicing-by-8 tables.
#include <cstdint>
#include <span>

namespace wa::sctp {

[[nodiscard]] uint32_t crc32c(std::span<const uint8_t> data) noexcept;
// Continues a CRC over more data: crc32cExtend(crc32c(a), b) == crc32c(a ++ b),
// crc32cExtend(0, a) == crc32c(a).
[[nodiscard]] uint32_t crc32cExtend(uint32_t crc, std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint32_t crc32cSoftware(std::span<const uint8_t> data) noexcept;
[[nodiscard]] bool crc32cHasHardware() noexcept;

}  // namespace wa::sctp
