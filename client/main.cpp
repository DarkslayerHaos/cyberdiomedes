/**
 * @file main.cpp
 * @brief Minimal Cyber Diomedes client: startup, login and the input loop.
 *
 * Chats are end-to-end encrypted; see src/session.hpp.
 */
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <openssl/ssl.h>
#include <sodium.h>

#include "src/chat.hpp"
#include "src/config.hpp"
#include "src/console.hpp"

using Identity::Bytes;

namespace
{
    bool update_contacts(Chat &chat)
    {
        try
        {
            chat.query();
            chat.refresh();
            return true;
        }
        catch (const std::exception &)
        {
            return false;
        }
    }

    /** Keeps the online marks up to date. */
    asio::awaitable<void> contacts_loop(Chat &chat)
    {
        asio::steady_timer timer(chat.link.stream.get_executor());

        for (;;)
        {
            if (!update_contacts(chat))
                co_return; // receive_loop reports the disconnection

            timer.expires_after(std::chrono::seconds(5));
            co_await timer.async_wait(asio::use_awaitable);
        }
    }

    /** Runs on the network thread. */
    asio::awaitable<void> receive_loop(Stream &socket, Chat &chat)
    {
        try
        {
            for (;;)
            {
                std::array<unsigned char, Protocol::HEADER_SIZE> header{};
                co_await asio::async_read(socket, asio::buffer(header), asio::use_awaitable);
                const std::size_t length = (std::size_t{header[0]} << 24) | (std::size_t{header[1]} << 16) |
                                           (std::size_t{header[2]} << 8) | std::size_t{header[3]};
                if (length == 0 || length > Protocol::MAX_BODY_SIZE)
                    break;
                Bytes body(length);
                co_await asio::async_read(socket, asio::buffer(body), asio::use_awaitable);
                chat.receive(body);
                chat.refresh();
            }
        }
        catch (const std::exception &)
        {
        }
        // The main thread is blocked reading input, so end the process here.
        Console::close_app();
        std::cout << "[!] Disconnected from server.";
        std::cout << std::endl;
        std::_Exit(1);
    }
}

int main(int, char *argv[])
{
    try
    {
        Console::init();
        if (sodium_init() < 0)
            throw std::runtime_error("libsodium failed to start");

        std::string host = "127.0.0.1", port = "5000", expected;
        load_config(std::filesystem::absolute(argv[0]).parent_path() / "client.ini", host, port, expected);

        Console::welcome();

        std::string name;
        do
        {
            std::cout << Console::field("nick") << std::flush;
            if (!Console::read_line(name))
                return 0;
        } while (!valid_name(name));

        Profile profile;
        if (!open_profile(profile, name))
            return 0;
        std::cout << '\n'
                  << Console::paint("90", "  Connecting to " + host + ":" + port + "...") << std::endl;

        asio::io_context io(1);
        // The certificate is self-signed: it is trusted only by its fingerprint.
        asio::ssl::context tls(asio::ssl::context::tls_client);
        SSL_CTX_set_min_proto_version(tls.native_handle(), TLS1_3_VERSION);
        Stream socket(io, tls);
        if (!connect_and_login(socket, host, port, expected, profile.key))
            return 1;

        Console::set_shell_prompt(name);
        Console::open_app();
        Console::print("[*] Connected.\n[*] Type /help.");

        std::atomic<bool> chatting{false};
        Link link{socket, io};
        Chat chat{link, profile, name, chatting, {}, {}, {}, {}};
        asio::co_spawn(io, receive_loop(socket, chat), asio::detached);
        chat.server = host + ":" + port;
        asio::co_spawn(io, ping_loop(link), asio::detached);
        asio::co_spawn(io, contacts_loop(chat), asio::detached);
        std::thread network([&io]
                            { io.run(); });

        std::string line;
        while (Console::read_line(line) && line != "/quit")
        {
            // A chat message is reprinted in the message format.
            if (chatting && !line.empty() && line[0] != '/' && line.size() <= MAX_MESSAGE_SIZE)
                Console::erase_input(line);

            // Stay below the server rate limit when many lines are pasted.
            std::this_thread::sleep_for(std::chrono::milliseconds(60));

            // Commands run on the network thread, so chat state needs no locks.
            asio::post(io, [&chat, line]
                       {
                           try
                           {
                               chat.command(line);
                               chat.refresh();
                           }
                           catch (const std::exception &error)
                           {
                               Console::print(std::string("[!] ") + error.what());
                           } });
        }

        asio::post(io, [&link, &chat]
                   {
                       try
                       {
                           chat.cancel_call();
                           if (!chat.peer.empty())
                               chat.command("/leave");
                       }
                       catch (const std::exception &)
                       {
                           // The connection is already gone.
                       }
                       link.stop_when_sent(); });
        network.join();
        Console::close_app();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Fatal: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
