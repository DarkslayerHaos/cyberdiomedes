/**
 * @file config.cpp
 * @brief Client settings (client.ini) and nick rules.
 */
#include "config.hpp"
#include "protocol.hpp"

#include <fstream>

bool valid_name(const std::string &name)
{
    return !name.empty() && name.size() <= Protocol::ID_SIZE &&
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-") == std::string::npos;
}

void load_config(const std::filesystem::path &path, std::string &host, std::string &port, std::string &fingerprint)
{
    if (!std::filesystem::exists(path))
        std::ofstream(path) << "; Cyber Diomedes client settings: server to connect to\n"
                               "host = 127.0.0.1\n"
                               "port = 5000\n"
                               "; server certificate fingerprint (see fingerprint.txt on the server)\n"
                               "fingerprint =\n";

    const auto trim = [](std::string text)
    {
        text.erase(0, text.find_first_not_of(" \t\r"));
        text.erase(text.find_last_not_of(" \t\r") + 1);
        return text;
    };

    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line))
    {
        const auto equals = line.find('=');
        if (line.empty() || line[0] == ';' || equals == std::string::npos)
            continue;
        const std::string key = trim(line.substr(0, equals));
        if (key == "host")
            host = trim(line.substr(equals + 1));
        else if (key == "fingerprint")
            fingerprint = trim(line.substr(equals + 1));
        else if (key == "port")
            port = trim(line.substr(equals + 1));
    }
}
