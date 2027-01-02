/**
 * @file network.cpp
 * @brief Connection to the server: TLS, login and framed packets.
 */
#include "network.hpp"

#include <array>
#include <chrono>
#include <iostream>
#include <memory>
#include <openssl/ssl.h>

#include "fingerprint.hpp"

using asio::ip::tcp;
using Identity::Bytes;
using Protocol::Type;

namespace
{
    Bytes make_frame(Type type, const Bytes &payload)
    {
        const std::size_t length = payload.size() + 1;
        Bytes frame{static_cast<unsigned char>(length >> 24), static_cast<unsigned char>(length >> 16),
                    static_cast<unsigned char>(length >> 8), static_cast<unsigned char>(length),
                    static_cast<unsigned char>(type)};
        frame.insert(frame.end(), payload.begin(), payload.end());
        return frame;
    }

    /** Blocking send, used only during login, before the network thread starts. */
    void send_frame(Stream &stream, Type type, const Bytes &payload = {})
    {
        asio::write(stream, asio::buffer(make_frame(type, payload)));
    }
}

Bytes read_frame(Stream &socket)
{
    std::array<unsigned char, Protocol::HEADER_SIZE> header{};
    asio::read(socket, asio::buffer(header));
    const std::size_t length = (std::size_t{header[0]} << 24) | (std::size_t{header[1]} << 16) |
                               (std::size_t{header[2]} << 8) | std::size_t{header[3]};
    if (length == 0 || length > Protocol::MAX_BODY_SIZE)
        throw std::runtime_error("invalid frame from server");
    Bytes body(length);
    asio::read(socket, asio::buffer(body));
    return body;
}

void Link::send(Type type, const Bytes &payload)
{
    queue.push_back(make_frame(type, payload));
    if (!writing)
    {
        writing = true;
        asio::co_spawn(io, write_loop(), asio::detached);
    }
}

void Link::stop_when_sent()
{
    stopping = true;
    if (!writing)
        io.stop();
}

asio::awaitable<void> Link::write_loop()
{
    try
    {
        while (!queue.empty())
        {
            co_await asio::async_write(stream, asio::buffer(queue.front()), asio::use_awaitable);
            queue.pop_front();
        }
    }
    catch (const std::exception &)
    {
        asio::error_code ignored;
        stream.lowest_layer().close(ignored); // receive_loop reports it
    }
    writing = false;
    if (stopping)
        io.stop();
}

asio::awaitable<void> ping_loop(Link &link)
{
    asio::steady_timer timer(link.stream.get_executor());
    for (;;)
    {
        timer.expires_after(std::chrono::seconds(20));
        co_await timer.async_wait(asio::use_awaitable);
        link.send(Type::Ping);
    }
}

bool connect_and_login(Stream &socket, const std::string &host, const std::string &port,
                       const std::string &expected, const Identity::Key &key)
{
    const Bytes public_key = Identity::public_bytes(key);
    tcp::resolver resolver(socket.get_executor());
    asio::error_code error;
    const auto endpoints = resolver.resolve(host, port, error);
    if (!error)
        asio::connect(socket.lowest_layer(), endpoints, error);
    if (error)
    {
        std::cerr << "Could not reach the server at " << host << ":" << port << ".\n"
                  << "Check that it is running and that client.ini is correct.\n";
        return false;
    }
    socket.handshake(asio::ssl::stream_base::client, error);
    if (error)
    {
        std::cerr << "Could not open a secure connection to " << host << ":" << port << ".\n"
                  << "Possible causes:\n"
                  << "  - too many connections from your network (server limit per IP)\n"
                  << "  - the server is full\n"
                  << "  - the server is running a different version\n";
        return false;
    }

    const std::unique_ptr<X509, decltype(&X509_free)> certificate(
        SSL_get1_peer_certificate(socket.native_handle()), &X509_free);
    const std::string received = fingerprint_of(certificate.get());
    if (normalize_fingerprint(expected) != normalize_fingerprint(received))
    {
        std::cerr << (expected.empty() ? "No fingerprint in client.ini.\n"
                                       : "WARNING: the server certificate does not match client.ini.\n")
                  << "Ask the server owner for the correct fingerprint.\n"
                  << "No application data or login credentials were sent.\n";
        return false;
    }

    Bytes hello{Protocol::VERSION};
    hello.insert(hello.end(), public_key.begin(), public_key.end());
    send_frame(socket, Type::Hello, hello);

    const Bytes challenge = read_frame(socket);
    if (static_cast<Type>(challenge[0]) != Type::Challenge || challenge.size() != 1 + Protocol::NONCE_SIZE)
        throw std::runtime_error("the server did not send a challenge (old version?)");
    send_frame(socket, Type::Auth,
               Identity::sign(key, Identity::login_message(received, challenge.data() + 1)));
    if (static_cast<Type>(read_frame(socket)[0]) != Type::Welcome)
        throw std::runtime_error("login refused (is this profile already online?)");
    return true;
}
