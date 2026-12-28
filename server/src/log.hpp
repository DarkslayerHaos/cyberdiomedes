/**
 * @file log.hpp
 * @brief Screen-only logging. Nothing is written to disk.
 */
#ifndef DIOMEDES_SERVER_LOG_HPP
#define DIOMEDES_SERVER_LOG_HPP

#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <string>

#ifdef _WIN32
#include <winsock2.h> // must come before windows.h
#include <windows.h>
#else
#include <unistd.h>
#endif

enum class Level
{
    Ok,
    Info,
    Warn,
    Fail
};

/** Colors only when writing to a terminal that understands them. */
inline bool log_colors()
{
    static const bool enabled = []
    {
#ifdef _WIN32
        HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        return GetConsoleMode(output, &mode) &&
               SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
#else
        return isatty(STDOUT_FILENO) != 0;
#endif
    }();
    return enabled;
}

inline void log_line(Level level, const std::string &message)
{
    static constexpr const char *TAGS[] = {"[ OK ]", "[INFO]", "[WARN]", "[FAIL]"};
    static constexpr const char *COLORS[] = {"\033[32m", "\033[36m", "\033[33m", "\033[31m"};

    const auto index = static_cast<std::size_t>(level);
    const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    // std::localtime is acceptable here: the server runs on a single thread.
    std::cout << std::put_time(std::localtime(&now), "%H:%M:%S") << "  "
              << (log_colors() ? COLORS[index] : "") << TAGS[index]
              << (log_colors() ? "\033[0m" : "") << "  " << message << std::endl;
}

#endif
