/**
 * @file config.hpp
 * @brief Client settings (client.ini) and nick rules.
 */

#ifndef DIOMEDES_CONFIG_HPP
#define DIOMEDES_CONFIG_HPP

#include <filesystem>
#include <string>

bool valid_name(const std::string &name);

/** Reads client.ini, creating it with defaults if it does not exist. */
void load_config(const std::filesystem::path &path, std::string &host, std::string &port, std::string &fingerprint);

#endif
