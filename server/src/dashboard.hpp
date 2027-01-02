/**
 * @file dashboard.hpp
 * @brief Full-screen server panel drawn with ANSI escape codes.
 */
#ifndef DIOMEDES_SERVER_DASHBOARD_HPP
#define DIOMEDES_SERVER_DASHBOARD_HPP

#include <chrono>
#include <cstddef>
#include <string>

struct DashboardInfo
{
    std::string bind;
    std::string fingerprint;
    std::size_t max_connections = 0;
    std::size_t max_per_ip = 0;
    int max_rate = 0;
    std::size_t connections = 0;
    std::size_t online = 0;
    std::size_t refused = 0;
    std::size_t packets = 0;
    std::chrono::seconds uptime{0};
};

namespace Dashboard
{
    /** Switches to the panel. Does nothing if the output is not a terminal. */
    void open();
    /** Restores the normal screen. */
    void close();
    bool active();
    void draw(const DashboardInfo &info);
}

#endif
