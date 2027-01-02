/**
 * @file server.hpp
 * @brief Relay server: tracks who is online and forwards packets.
 */
#ifndef DIOMEDES_SERVER_HPP
#define DIOMEDES_SERVER_HPP

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <array>
#include <cstddef>
#include <map>
#include <memory>
#include <set>
#include <string>

#include "config.hpp"
#include "dashboard.hpp"
#include "protocol.hpp"

using ClientId = std::array<unsigned char, Protocol::ID_SIZE>;

class Session;

class Server
{
public:
    Server(asio::io_context &io, const ServerConfig &config, asio::ssl::context &tls);

    /** Accepts connections until stop() is called. */
    asio::awaitable<void> run();
    void stop();
    /** Fills the counters and limits shown on the panel. */
    void fill(DashboardInfo &info) const;

private:
    friend class Session;

    asio::ip::tcp::acceptor acceptor_;
    asio::ssl::context &tls_;
    std::size_t max_connections_;
    std::size_t max_per_ip_;
    int rate_limit_;
    std::size_t refused_ = 0;
    std::size_t packets_ = 0; // received since start, for the activity graph
    std::multiset<asio::ip::address> addresses_; // memory only, never logged
    std::size_t next_number_ = 1;
    std::map<ClientId, std::shared_ptr<Session>> online_;
    std::map<std::size_t, std::weak_ptr<Session>> sessions_;
    std::string fingerprint_;
};

#endif
