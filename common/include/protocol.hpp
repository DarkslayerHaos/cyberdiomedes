/**
 * @file protocol.hpp
 * @brief Wire protocol shared by the Cyber Diomedes server and client.
 *
 * Frame: [4 bytes body length, big-endian][1 byte type][payload]
 * The length counts the type byte plus the payload.
 */
#ifndef DIOMEDES_PROTOCOL_HPP
#define DIOMEDES_PROTOCOL_HPP

#include <cstddef>
#include <cstdint>

namespace Protocol
{
    inline constexpr std::uint8_t VERSION = 0x03;
    inline constexpr std::size_t PUBLIC_KEY_SIZE = 2592; // ML-DSA-87
    inline constexpr std::size_t SIGNATURE_SIZE = 4627;  // ML-DSA-87
    inline constexpr std::size_t NONCE_SIZE = 32;
    inline constexpr std::size_t HEADER_SIZE = 4;
    inline constexpr std::size_t ID_SIZE = 16;
    inline constexpr std::size_t MAX_BODY_SIZE = 64 * 1024;
    inline constexpr std::size_t MAX_QUERY_IDS = 256;

    enum class Type : std::uint8_t
    {
        Hello = 1,   // client -> server: version(1) public key
        Welcome = 2, // server -> client: empty
        Send = 3,    // client -> server: recipient id(16) data
        Deliver = 4, // server -> client: sender id(16) data
        Offline = 5, // server -> client: recipient id(16)
        Query = 6,   // client -> server: N * id(16)
        Status = 7,  // server -> client: N * (0 | 1)
        Ping = 8,    // client -> server: empty
        Pong = 9,    // server -> client: empty
        Error = 10,  // server -> client: code(1)
        Challenge = 11, // server -> client: nonce(32)
        Auth = 12       // client -> server: signature
    };

    enum class ErrorCode : std::uint8_t
    {
        BadVersion = 1,
        BadPacket = 2,
        IdInUse = 3,
        RateLimited = 4,
        AuthFailed = 5
    };
}

#endif
