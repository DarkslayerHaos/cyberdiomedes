/**
 * @file config.hpp
 * @brief Loads server.ini, creating it with defaults if it does not exist.
 */
#ifndef DIOMEDES_SERVER_CONFIG_HPP
#define DIOMEDES_SERVER_CONFIG_HPP

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

struct ServerConfig
{
    std::string bind = "127.0.0.1";
    std::uint16_t port = 5000;
    std::size_t max_connections = 256;
    std::size_t max_per_ip = 2; // 0 = no limit
    int rate_limit = 50;        // packets per second per connection
};

/** @throws std::runtime_error on unreadable files or invalid values. */
ServerConfig load_config(const std::filesystem::path &path);

#endif
