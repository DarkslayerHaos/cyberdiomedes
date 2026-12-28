#include "config.hpp"

#include <charconv>
#include <fstream>
#include <stdexcept>

namespace
{
    std::string trim(const std::string &text)
    {
        const auto first = text.find_first_not_of(" \t\r");
        if (first == std::string::npos)
            return {};
        const auto last = text.find_last_not_of(" \t\r");
        return text.substr(first, last - first + 1);
    }

    void write_default(const std::filesystem::path &path)
    {
        std::ofstream out(path);
        out << "; Cyber Diomedes server settings\n"
               "; bind: 127.0.0.1 = this computer only (also works with ngrok)\n"
               ";       0.0.0.0   = all network interfaces (LAN, VPS)\n"
               "bind = 127.0.0.1\n"
               "port = 5000\n"
               "; max_per_ip: simultaneous connections from one IP (0 = no limit)\n"
               "; Behind ngrok or another tunnel every client has the same IP.\n"
               "max_per_ip = 2\n";
        if (!out)
            throw std::runtime_error("could not create " + path.string());
    }
}

ServerConfig load_config(const std::filesystem::path &path)
{
    if (!std::filesystem::exists(path))
        write_default(path);

    std::ifstream in(path);
    if (!in)
        throw std::runtime_error("could not read " + path.string());

    ServerConfig config;
    std::string line;
    while (std::getline(in, line))
    {
        line = trim(line);
        if (line.empty() || line[0] == ';' || line[0] == '#')
            continue;

        const auto equals = line.find('=');
        if (equals == std::string::npos)
            throw std::runtime_error("invalid line in server.ini: " + line);

        const std::string key = trim(line.substr(0, equals));
        const std::string value = trim(line.substr(equals + 1));

        if (key == "bind")
        {
            config.bind = value;
        }
        else if (key == "port")
        {
            unsigned int port = 0;
            const char *end = value.data() + value.size();
            const auto result = std::from_chars(value.data(), end, port);
            if (result.ec != std::errc{} || result.ptr != end || port == 0 || port > 65535)
                throw std::runtime_error("invalid port: " + value);
            config.port = static_cast<std::uint16_t>(port);
        }
        else if (key == "max_per_ip")
        {
            const char *end = value.data() + value.size();
            const auto result = std::from_chars(value.data(), end, config.max_per_ip);
            if (result.ec != std::errc{} || result.ptr != end)
                throw std::runtime_error("invalid max_per_ip: " + value);
        }
        else if (key == "log_ip")
        {
            // Removed setting, ignored so that old server.ini files still load.
        }
        else
        {
            throw std::runtime_error("unknown setting: " + key);
        }
    }
    return config;
}
