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
    inline constexpr const char *APP_VERSION = "0.1";

    inline constexpr const char *ART = R"(
▄▀▀▀ ▄  ▄ █▄▄   ▄▄  ▄ ▄▄ █▀▀▄ ▀  ▄▄  ▄▄▄▄   ▄▄   ▄▄█  ▄▄   ▄▄▄ 
█    █  █ █  █ █▀▀▀ █▀   █  █ █ █  █ █ █ █ █▀▀▀ █  █ █▀▀▀ ▀▀▄▄ 
 ▀▀▀  ▀▀█ ▀▀▀   ▀▀▀ ▀    ▀▀▀  ▀  ▀▀  ▀ ▀ ▀  ▀▀▀  ▀▀▀  ▀▀▀ ▀▀▀  
      ▀▀                                                       
)";

    /** @param role for example "relay server" or "client" */
    inline std::string text(const std::string &role)
    {
        return std::string(ART) + "  " + role + " v" + APP_VERSION + " | by " + AUTHOR + "\n";
    }
}

#endif
