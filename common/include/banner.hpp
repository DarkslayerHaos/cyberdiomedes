/**
 * @file banner.hpp
 * @brief Start-up art and credits shared by the server and the client.
 */
#ifndef DIOMEDES_BANNER_HPP
#define DIOMEDES_BANNER_HPP

#include <string>

namespace Banner
{
    inline constexpr const char *AUTHOR = "https://github.com/DarkslayerHaos"; // change the credits here
    inline constexpr const char *APP_VERSION = "0.3";

    inline constexpr const char *ART = R"(
▄▀▀▀ ▄  ▄ █▄▄   ▄▄  ▄ ▄▄ █▀▀▄ ▀  ▄▄  ▄▄▄▄   ▄▄   ▄▄█  ▄▄   ▄▄▄ 
█    █  █ █  █ █▀▀▀ █▀   █  █ █ █  █ █ █ █ █▀▀▀ █  █ █▀▀▀ ▀▀▄▄ 
 ▀▀▀  ▀▀█ ▀▀▀   ▀▀▀ ▀    ▀▀▀  ▀  ▀▀  ▀ ▀ ▀  ▀▀▀  ▀▀▀  ▀▀▀ ▀▀▀  
      ▀▀                                                       
)";

    /** One shade of cyan/blue for each line of the logo (same as the client). */
    inline constexpr const char *SHADES[] = {"38;5;123", "38;5;81", "38;5;39", "38;5;27"};

    inline std::string paint(const char *code, const std::string &text)
    {
        return "\033[" + std::string(code) + "m" + text + "\033[0m";
    }

    /** @param role for example "relay server" or "client" */
    inline std::string text(const std::string &role)
    {
        return std::string(ART) + "  " + role + " v" + APP_VERSION + " | by " + AUTHOR + "\n";
    }
}

#endif
