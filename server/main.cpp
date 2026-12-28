/**
 * @file main.cpp
 * @brief Entry point of the Cyber Diomedes relay server.
 */
#include <csignal>
#include <filesystem>
#include <iostream>

#include "banner.hpp"
#include "src/config.hpp"
#include "src/log.hpp"
#include "src/server.hpp"

int main(int, char *argv[])
{
    try
    {
        // server.ini lives next to the executable.
        const auto directory = std::filesystem::absolute(argv[0]).parent_path();
        const ServerConfig config = load_config(directory / "server.ini");

        asio::io_context io(1);
        Server server(io, config);

        asio::signal_set signals(io, SIGINT, SIGTERM);
        signals.async_wait([&](const asio::error_code &error, int)
                           {
                               if (!error)
                               {
                                   log_line(Level::Info, "shutting down");
                                   server.stop();
                               } });

#ifdef _WIN32
        SetConsoleOutputCP(CP_UTF8); // the banner uses UTF-8 characters
#endif
        std::cout << Banner::text("relay server")
                  << "  end-to-end encrypted | no logs on disk | Ctrl+C to stop\n\n";
        log_line(Level::Ok, "listening on " + config.bind + ":" + std::to_string(config.port));

        asio::co_spawn(io, server.run(), asio::detached);
        io.run();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Fatal: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
