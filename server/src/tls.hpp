/**
 * @file tls.hpp
 * @brief Server certificate: created on first run, then reused.
 */
#ifndef DIOMEDES_SERVER_TLS_HPP
#define DIOMEDES_SERVER_TLS_HPP

#include <asio/ssl.hpp>
#include <filesystem>
#include <string>

/**
 * Loads server.crt and server.key from the directory, creating them if needed,
 * and writes fingerprint.txt for the users.
 * @return the certificate fingerprint.
 */
std::string setup_tls(asio::ssl::context &context, const std::filesystem::path &directory);

#endif
