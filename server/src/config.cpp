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

    std::size_t number(const std::string &key, const std::string &value, std::size_t min, std::size_t max)
    {
        std::size_t result = 0;
        const char *end = value.data() + value.size();
        const auto parsed = std::from_chars(value.data(), end, result);
        if (parsed.ec != std::errc{} || parsed.ptr != end || result < min || result > max)
            throw std::runtime_error(key + " must be between " + std::to_string(min) + " and " +
                                     std::to_string(max) + ", got: " + value);
        return result;
    }

    void write_default(const std::filesystem::path &path)
    {
        std::ofstream out(path);
        out << "; Cyber Diomedes server\n"
               "\n"
               "[network]\n"
               "; 127.0.0.1 = this computer only, 0.0.0.0 = LAN or VPS\n"
               "bind = 127.0.0.1\n"
               "port = 5000\n"
               "\n"
               "[limits]\n"
               "max_connections = 256\n"
               "; 0 = no limit (use 0 behind ngrok)\n"
               "max_per_ip = 2\n"
               "; packets per second for each connection\n"
               "rate_limit = 50\n";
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
        if (line.empty() || line[0] == ';' || line[0] == '#' || line[0] == '[')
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
            config.port = static_cast<std::uint16_t>(number(key, value, 1, 65535));
        }
        else if (key == "max_connections")
        {
            config.max_connections = number(key, value, 1, 1024);
        }
        else if (key == "max_per_ip")
        {
            config.max_per_ip = number(key, value, 0, 1024);
        }
        else if (key == "rate_limit")
        {
            config.rate_limit = static_cast<int>(number(key, value, 20, 200));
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
