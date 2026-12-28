/**
 * @file main.cpp
 * @brief Minimal Cyber Diomedes client.
 *
 * Chats are end-to-end encrypted; see src/session.hpp.
 */
#include <asio.hpp>
#include <algorithm>
#include <array>
#include <atomic>
#include <sodium.h>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#include "protocol.hpp"
#include "banner.hpp"
#include "src/console.hpp"
#include "src/profile.hpp"
#include "src/session.hpp"

using asio::ip::tcp;
using Identity::Bytes;
using Protocol::Type;

namespace
{
    constexpr std::size_t MAX_MESSAGE_SIZE = 4096;

    bool valid_name(const std::string &name)
    {
        return !name.empty() && name.size() <= Protocol::ID_SIZE &&
               name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_-") == std::string::npos;
    }

    /** Reads client.ini, creating it with defaults if it does not exist. */
    void load_config(const std::filesystem::path &path, std::string &host, std::string &port)
    {
        if (!std::filesystem::exists(path))
            std::ofstream(path) << "; Cyber Diomedes client settings: server to connect to\n"
                                   "host = 127.0.0.1\n"
                                   "port = 5000\n";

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
            else if (key == "port")
                port = trim(line.substr(equals + 1));
        }
    }

    void send_frame(tcp::socket &socket, Type type, const Bytes &payload = {})
    {
        const std::size_t length = payload.size() + 1;
        Bytes frame{static_cast<unsigned char>(length >> 24), static_cast<unsigned char>(length >> 16),
                    static_cast<unsigned char>(length >> 8), static_cast<unsigned char>(length),
                    static_cast<unsigned char>(type)};
        frame.insert(frame.end(), payload.begin(), payload.end());
        asio::write(socket, asio::buffer(frame));
    }

    Bytes read_frame(tcp::socket &socket)
    {
        std::array<unsigned char, Protocol::HEADER_SIZE> header{};
        asio::read(socket, asio::buffer(header));
        const std::size_t length = (std::size_t{header[0]} << 24) | (std::size_t{header[1]} << 16) |
                                   (std::size_t{header[2]} << 8) | std::size_t{header[3]};
        if (length == 0 || length > Protocol::MAX_BODY_SIZE)
            throw std::runtime_error("invalid frame from server");
        Bytes body(length);
        asio::read(socket, asio::buffer(body));
        return body;
    }

    /** First byte of the data relayed between two clients. */
    enum class Kind : unsigned char
    {
        Request = 1, // followed by the sender's nick
        Accept = 2,
        Deny = 3,
        Text = 4,
        Leave = 5
    };

    /** Chat state. Every member is used only by the network thread. */
    struct Chat
    {
        tcp::socket &socket;
        Profile &profile;
        std::string nick;
        std::atomic<bool> &chatting;   // read by the input thread
        Bytes peer, calling, incoming; // IDs; empty when unused
        std::vector<std::string> queried;
        E2E::Session session{};
        E2E::Offer offer{};  // our pending request
        Bytes request{};     // their pending request

        Bytes my_id() const { return Identity::make_id(Identity::public_bytes(profile.key)); }

        std::string name_of(const Bytes &id) const
        {
            for (const auto &[name, contact] : profile.contacts)
                if (contact == id)
                    return name;
            return Identity::to_hex(id.data());
        }

        void transmit(const Bytes &to, Kind kind, const Bytes &data = {})
        {
            Bytes payload = to;
            payload.push_back(static_cast<unsigned char>(kind));
            payload.insert(payload.end(), data.begin(), data.end());
            send_frame(socket, Type::Send, payload);
        }

        void set_peer(const Bytes &id)
        {
            peer = id;
            chatting = !peer.empty();
            if (peer.empty())
                session.clear();
            if (peer.empty())
                Console::set_shell_prompt(nick);
            else
                Console::set_chat_prompt(name_of(peer));
        }

        /** Contact name, or the start of the ID for unknown people. */
        std::string label(const Bytes &id) const
        {
            const std::string name = name_of(id);
            return name == Identity::to_hex(id.data()) ? name.substr(0, 8) : name;
        }

        void show_message(const std::string &text, bool own)
        {
            const std::string other = label(peer);
            const std::size_t width = std::max<std::size_t>(other.size(), 3);
            Console::message(own ? "you" : other, width, text, own);
        }

        void command(const std::string &line)
        {
            const auto space = line.find(' ');
            const std::string word = line.substr(0, space);
            const std::string rest = space == std::string::npos ? "" : line.substr(space + 1);

            if (line.empty())
                Console::prompt();
            else if (word == "/help")
                Console::print("/id                 show your ID\n"
                               "/add <nick> <id>    save a contact\n"
                               "/remove <nick>      delete a contact\n"
                               "/contacts           list contacts and who is online\n"
                               "/chat <nick|id>     ask someone to chat\n"
                               "/accept, /deny      answer a request\n"
                               "/leave              leave the chat\n"
                               "/block [nick|id]    ignore someone (no argument: current request)\n"
                               "/unblock <nick|id>  undo a block\n"
                               "/private on|off     only contacts can send you requests\n"
                               "/quit               exit");
            else if (word == "/id")
                Console::print("[*] Your ID: " + Identity::to_hex(Identity::make_id(Identity::public_bytes(profile.key)).data()));
            else if (word == "/add")
            {
                const auto split = rest.find(' ');
                const std::string name = rest.substr(0, split);
                const Bytes id = split == std::string::npos ? Bytes{} : Identity::from_hex(rest.substr(split + 1));
                if (!valid_name(name) || id.empty())
                    Console::print("[!] Usage: /add <nick> <id>");
                else if (profile.contacts.count(name))
                    Console::print("[!] You already have a contact named " + name + ".");
                else
                {
                    profile.contacts[name] = id;
                    profile.save();
                    Console::print("[*] Contact saved.");
                }
            }
            else if (word == "/remove")
            {
                if (!profile.contacts.erase(rest))
                    Console::print("[!] Usage: /remove <nick> (see /contacts)");
                else
                {
                    profile.save();
                    if (!peer.empty())
                        set_peer(Bytes(peer)); // refresh the window title
                    Console::print("[*] " + rest + " removed.");
                }
            }
            else if (word == "/contacts")
            {
                Bytes ids;
                queried.clear();
                for (const auto &[name, id] : profile.contacts)
                {
                    if (queried.size() == Protocol::MAX_QUERY_IDS)
                        break;
                    queried.push_back(name);
                    ids.insert(ids.end(), id.begin(), id.end());
                }
                if (queried.empty())
                    Console::print("[*] No contacts yet. Use /add.");
                else
                    send_frame(socket, Type::Query, ids);
            }
            else if (word == "/chat")
            {
                const auto found = profile.contacts.find(rest);
                const Bytes id = found != profile.contacts.end() ? found->second : Identity::from_hex(rest);
                if (id.empty())
                    Console::print("[!] Unknown contact or invalid ID.");
                else if (!peer.empty())
                    Console::print("[!] /leave the current chat first.");
                else
                {
                    calling = id;
                    offer = E2E::offer(profile.key, my_id(), id, nick);
                    transmit(id, Kind::Request, offer.message);
                    Console::print("[*] Waiting for " + name_of(id) + "...");
                }
            }
            else if (word == "/accept" || word == "/deny")
            {
                if (incoming.empty())
                    Console::print("[!] No pending request.");
                else if (word == "/deny")
                {
                    transmit(incoming, Kind::Deny);
                    incoming.clear();
                    request.clear();
                    Console::prompt();
                }
                else if (!peer.empty())
                    Console::print("[!] /leave the current chat first.");
                else
                {
                    transmit(incoming, Kind::Accept, E2E::accept(profile.key, my_id(), incoming, request, session));
                    request.clear();
                    offer = {};
                    set_peer(incoming);
                    incoming.clear();
                    calling.clear();
                    Console::print("[*] Secure chat started.");
                }
            }
            else if (word == "/leave" && !peer.empty())
            {
                transmit(peer, Kind::Leave, session.seal(static_cast<unsigned char>(Kind::Leave), ""));
                set_peer({});
                Console::print("[*] You left the chat.");
            }
            else if (word == "/block" || word == "/unblock")
            {
                const auto found = profile.contacts.find(rest);
                const Bytes id = rest.empty() ? (word == "/block" ? incoming : Bytes{})
                                 : found != profile.contacts.end() ? found->second
                                                                   : Identity::from_hex(rest);
                if (id.empty())
                    Console::print("[!] Usage: " + word + " <nick|id>");
                else if (word == "/unblock")
                {
                    profile.blocked.erase(id);
                    profile.save();
                    Console::print("[*] Unblocked " + label(id) + ".");
                }
                else
                {
                    profile.blocked.insert(id);
                    profile.save();
                    if (id == peer)
                    {
                        command("/leave");
                    }
                    if (id == incoming)
                    {
                        incoming.clear();
                        request.clear();
                    }
                    if (id == calling)
                        calling.clear();
                    Console::print("[*] Blocked " + label(id) + ".");
                }
            }
            else if (word == "/private" && (rest == "on" || rest == "off"))
            {
                profile.contacts_only = rest == "on";
                profile.save();
                Console::print("[*] Private mode " + rest + ".");
            }
            else if (line[0] == '/')
                Console::print("[!] Unknown command. Type /help.");
            else if (peer.empty())
                Console::print("[!] No active chat. Use /chat or /accept.");
            else if (line.size() > MAX_MESSAGE_SIZE)
                Console::print("[!] Message too long.");
            else
            {
                transmit(peer, Kind::Text, session.seal(static_cast<unsigned char>(Kind::Text), line));
                show_message(Console::sanitize(line), true);
            }
        }

        void receive(const Bytes &body)
        {
            const auto type = static_cast<Type>(body[0]);
            const Bytes data(body.begin() + 1, body.end());

            if (type == Type::Status && data.size() == queried.size())
            {
                std::size_t width = 0;
                for (const std::string &name : queried)
                    width = std::max(width, name.size());
                for (std::size_t i = 0; i < data.size(); ++i)
                    Console::status(queried[i], width, data[i] != 0);
                return;
            }
            if (data.size() < Protocol::ID_SIZE)
                return;

            const Bytes from(data.begin(), data.begin() + Protocol::ID_SIZE);
            if (type == Type::Offline)
            {
                // Ignore notices about people we are not dealing with.
                if (from != peer && from != calling && from != incoming)
                    return;
                if (from == calling)
                    calling.clear();
                if (from == incoming)
                {
                    incoming.clear();
                    request.clear();
                }
                if (from == peer)
                    set_peer({});
                Console::print("[!] " + name_of(from) + " is offline.");
                return;
            }
            if (type != Type::Deliver || data.size() == Protocol::ID_SIZE || profile.blocked.count(from))
                return;

            const auto kind = static_cast<Kind>(data[Protocol::ID_SIZE]);
            const Bytes content(data.begin() + Protocol::ID_SIZE + 1, data.end());

            if (kind == Kind::Request && from != peer)
            {
                const bool known = name_of(from) != Identity::to_hex(from.data());
                if (profile.contacts_only && !known)
                    return;
                // Keep one request at a time, so another one cannot replace it.
                if (!incoming.empty() && incoming != from)
                    return transmit(from, Kind::Deny);
                std::string claimed;
                if (!E2E::check_offer(content, from, my_id(), claimed))
                    return Console::print("[!] Dropped a chat request with an invalid signature.");
                incoming = from;
                request = content;
                claimed = Console::sanitize(claimed).substr(0, Protocol::ID_SIZE);
                const std::string who = known ? name_of(from) : "unknown, calls itself \"" + claimed + "\"";
                Console::print("[?] Chat request from " + who + "\n    ID " + Identity::to_hex(from.data()) +
                               "\n    /accept, /deny or /block");
            }
            else if (kind == Kind::Accept && from == calling && peer.empty())
            {
                if (!E2E::finish(offer, from, my_id(), content, session))
                    return Console::print("[!] Invalid answer (bad signature). Chat not started.");
                offer = {};
                calling.clear();
                set_peer(from);
                Console::print("[*] " + name_of(from) + " accepted. Secure chat started.");
            }
            else if (kind == Kind::Deny && from == calling)
            {
                calling.clear();
                offer = {};
                Console::print("[!] " + name_of(from) + " declined.");
            }
            else if ((kind == Kind::Text || kind == Kind::Leave) && from == peer)
            {
                std::string text;
                if (!session.open(static_cast<unsigned char>(kind), content, text))
                    return Console::print("[!] Dropped a message that failed verification.");
                if (kind == Kind::Text)
                    show_message(Console::sanitize(text), false);
                else
                {
                    set_peer({});
                    Console::print("[*] " + name_of(from) + " left the chat.");
                }
            }
        }
    };

    /** Runs on the network thread. */
    asio::awaitable<void> receive_loop(tcp::socket &socket, Chat &chat)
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
            }
        }
        catch (const std::exception &)
        {
        }
        // The main thread is blocked reading input, so end the process here.
        Console::print("[!] Disconnected from server.");
        std::cout << std::endl;
        std::_Exit(1);
    }

    asio::awaitable<void> ping_loop(tcp::socket &socket)
    {
        asio::steady_timer timer(socket.get_executor());
        for (;;)
        {
            timer.expires_after(std::chrono::seconds(20));
            co_await timer.async_wait(asio::use_awaitable);
            asio::error_code error;
            const std::array<unsigned char, 5> ping{0, 0, 0, 1, static_cast<unsigned char>(Type::Ping)};
            asio::write(socket, asio::buffer(ping), error);
        }
    }
}

int main(int, char *argv[])
{
    try
    {
        Console::init();
        if (sodium_init() < 0)
            throw std::runtime_error("libsodium failed to start");

        std::string host = "127.0.0.1", port = "5000";
        load_config(std::filesystem::absolute(argv[0]).parent_path() / "client.ini", host, port);

        std::cout << Banner::text("client") << "  end-to-end encrypted | no chat history\n\n";

        std::string name;
        do
        {
            std::cout << "nick (a-z, 0-9, _ or -, max 16): " << std::flush;
            if (!Console::read_line(name))
                return 0;
        } while (!valid_name(name));

        Profile profile;
        if (!open_profile(profile, name))
            return 0;
        const Bytes public_key = Identity::public_bytes(profile.key);

        asio::io_context io(1);
        tcp::socket socket(io);
        tcp::resolver resolver(io);
        asio::connect(socket, resolver.resolve(host, port));

        Bytes hello{Protocol::VERSION};
        hello.insert(hello.end(), public_key.begin(), public_key.end());
        send_frame(socket, Type::Hello, hello);

        const Bytes challenge = read_frame(socket);
        if (static_cast<Type>(challenge[0]) != Type::Challenge || challenge.size() != 1 + Protocol::NONCE_SIZE)
            throw std::runtime_error("the server did not send a challenge (old version?)");
        send_frame(socket, Type::Auth, Identity::sign(profile.key, Identity::login_message(challenge.data() + 1)));
        if (static_cast<Type>(read_frame(socket)[0]) != Type::Welcome)
            throw std::runtime_error("login refused (is this profile already online?)");

        Console::set_shell_prompt(name);
        Console::print("[*] Connected. Your ID: " + Identity::to_hex(Identity::make_id(public_key).data()) +
                       "\n[*] Type /help.");

        std::atomic<bool> chatting{false};
        Chat chat{socket, profile, name, chatting, {}, {}, {}, {}};
        asio::co_spawn(io, receive_loop(socket, chat), asio::detached);
        asio::co_spawn(io, ping_loop(socket), asio::detached);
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
                           }
                           catch (const std::exception &error)
                           {
                               Console::print(std::string("[!] ") + error.what());
                           } });
        }

        asio::post(io, [&io, &chat]
                   {
                       try
                       {
                           if (!chat.peer.empty())
                               chat.command("/leave");
                       }
                       catch (const std::exception &)
                       {
                           // The connection is already gone.
                       }
                       io.stop(); });
        network.join();
    }
    catch (const std::exception &error)
    {
        std::cerr << "Fatal: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
