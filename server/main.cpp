/**
 * @file main.cpp
 * @brief Entry point of the Cyber Diomedes relay server.
 */
#include <chrono>
#include <csignal>
#include <functional>
#include <filesystem>
#include <iostream>

#include "banner.hpp"
#include "src/config.hpp"
#include "src/dashboard.hpp"
#include "src/log.hpp"
#include "src/server.hpp"
#include "src/tls.hpp"

int main(int, char *argv[])
{
    try
    {
#ifdef _WIN32
        SetConsoleTitleA("Cyber Diomedes - Server");
#endif
        // server.ini lives next to the executable.
        const auto directory = std::filesystem::absolute(argv[0]).parent_path();
        const ServerConfig config = load_config(directory / "server.ini");

        asio::io_context io(1);
        asio::ssl::context tls(asio::ssl::context::tls_server);
        const std::string fingerprint = setup_tls(tls, directory);
        Server server(io, config, tls);

        // Redraws the panel every second.
        asio::steady_timer refresh(io);
        const auto started = std::chrono::steady_clock::now();
        std::function<void()> redraw = [&]
        {
            DashboardInfo info;
            server.fill(info);
            info.fingerprint = fingerprint;
            info.bind = config.bind + ":" + std::to_string(config.port);
            info.uptime = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - started);
            Dashboard::draw(info);
            refresh.expires_after(std::chrono::seconds(1));
            refresh.async_wait([&](const asio::error_code &error)
                               {
                                   if (!error)
                                       redraw(); });
        };

        asio::signal_set signals(io, SIGINT, SIGTERM);
        signals.async_wait([&](const asio::error_code &error, int)
                           {
                               if (!error)
                               {
                                   log_line(Level::Info, "shutting down");
                                   server.stop();
                                   refresh.cancel();
                                   Dashboard::close();
                               } });

        Dashboard::open();
        log_to_panel() = Dashboard::active();

        // Plain text only when there is no panel (output redirected to a file, for example).
        if (!Dashboard::active())
            std::cout << Banner::text("Relay server")
                      << "  end-to-end encrypted | no logs on disk | Ctrl+C to stop\n\n";

        log_line(Level::Ok, "listening on " + config.bind + ":" + std::to_string(config.port));
        // The panel does not show it: copy it from fingerprint.txt.
        if (!Dashboard::active())
            log_line(Level::Info, "fingerprint " + fingerprint);
        asio::co_spawn(io, server.run(), asio::detached);
        if (Dashboard::active())
            redraw();
        io.run();
        Dashboard::close();
    }
    catch (const std::exception &error)
    {
        Dashboard::close();
        std::cerr << "Fatal: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
