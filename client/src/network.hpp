/**
 * @file network.hpp
 * @brief Connection to the server: TLS, login and framed packets.
 */

#ifndef DIOMEDES_NETWORK_HPP
#define DIOMEDES_NETWORK_HPP

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <deque>
#include <string>

#include "identity.hpp"
#include "protocol.hpp"

using Stream = asio::ssl::stream<asio::ip::tcp::socket>;

/** Blocking read of one frame, used only during login. */
Identity::Bytes read_frame(Stream &socket);

/**
 * Connects, checks the server fingerprint and logs in.
 * @return false if it failed and the reason was already printed.
 */
bool connect_and_login(Stream &socket, const std::string &host, const std::string &port,
                       const std::string &expected, const Identity::Key &key);

/**
 * Queued writer. A TLS stream must not mix a blocking write with a pending
 * read, so everything is written asynchronously, one frame at a time.
 * Used only by the network thread.
 */
struct Link
{
    Stream &stream;
    asio::io_context &io;
    std::deque<Identity::Bytes> queue{};
    bool writing = false;
    bool stopping = false;

    void send(Protocol::Type type, const Identity::Bytes &payload = {});
    /** Stops the network thread once everything queued has been sent. */
    void stop_when_sent();
    asio::awaitable<void> write_loop();
};

asio::awaitable<void> ping_loop(Link &link);

#endif
