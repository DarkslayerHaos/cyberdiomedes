/**
 * @file main.cpp
 * @brief Minimal Cyber Diomedes client.
 *
 * Chats are end-to-end encrypted; see src/session.hpp.
 */
#include <asio.hpp>
#include <asio/ssl.hpp>
#include <deque>
#include <algorithm>
#include <array>
#include <map>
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
#include <openssl/ssl.h>

#include "protocol.hpp"
#include "banner.hpp"
#include "fingerprint.hpp"
#include "src/console.hpp"
#include "src/profile.hpp"
#include "src/session.hpp"

using asio::ip::tcp;
using Stream = asio::ssl::stream<tcp::socket>;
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
    void load_config(const std::filesystem::path &path, std::string &host, std::string &port, std::string &fingerprint)
    {
        if (!std::filesystem::exists(path))
            std::ofstream(path) << "; Cyber Diomedes client settings: server to connect to\n"
                                   "host = 127.0.0.1\n"
                                   "port = 5000\n"
                                   "; server certificate fingerprint (see fingerprint.txt on the server)\n"
                                   "fingerprint =\n";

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
            else if (key == "fingerprint")
                fingerprint = trim(line.substr(equals + 1));
            else if (key == "port")
                port = trim(line.substr(equals + 1));
        }
    }

    Bytes make_frame(Type type, const Bytes &payload)
    {
        const std::size_t length = payload.size() + 1;
        Bytes frame{static_cast<unsigned char>(length >> 24), static_cast<unsigned char>(length >> 16),
                    static_cast<unsigned char>(length >> 8), static_cast<unsigned char>(length),
                    static_cast<unsigned char>(type)};
        frame.insert(frame.end(), payload.begin(), payload.end());
        return frame;
    }

    /** Blocking send, used only during login, before the network thread starts. */
    void send_frame(Stream &stream, Type type, const Bytes &payload = {})
    {
        asio::write(stream, asio::buffer(make_frame(type, payload)));
    }

    /**
     * Queued writer. A TLS stream must not mix a blocking write with a pending
     * read, so everything is written asynchronously, one frame at a time.
     * Used only by the network thread.
     */
    struct Link
    {
        Stream &stream;
        asio::io_context &io;
        std::deque<Bytes> queue{};
        bool writing = false;
        bool stopping = false;

        void send(Type type, const Bytes &payload = {})
        {
            queue.push_back(make_frame(type, payload));
            if (!writing)
            {
                writing = true;
                asio::co_spawn(io, write_loop(), asio::detached);
            }
        }

        /** Stops the network thread once everything queued has been sent. */
        void stop_when_sent()
        {
            stopping = true;
            if (!writing)
                io.stop();
        }

        asio::awaitable<void> write_loop()
        {
            try
            {
                while (!queue.empty())
                {
                    co_await asio::async_write(stream, asio::buffer(queue.front()), asio::use_awaitable);
                    queue.pop_front();
                }
            }
            catch (const std::exception &)
            {
                asio::error_code ignored;
                stream.lowest_layer().close(ignored); // receive_loop reports it
            }
            writing = false;
            if (stopping)
                io.stop();
        }
    };

    Bytes read_frame(Stream &socket)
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
        Leave = 5,
        Cancel = 6 // the caller gave up, or an accept arrived too late
    };

    constexpr std::size_t MAX_PENDING = 20;

    /** A verified chat request waiting for /accept or /deny. */
    struct Pending
    {
        int number; // does not change while the request is listed
        Bytes id, request;
        std::string claimed; // nick the sender uses for itself, unverified
    };

    /** Chat state. Every member is used only by the network thread. */
    struct Chat
    {
        Link &link;
        Profile &profile;
        std::string nick;
        std::atomic<bool> &chatting; // read by the input thread
        Bytes peer, calling;         // IDs; empty when unused
        std::vector<std::string> queried;
        std::map<std::string, bool> online{}; // contacts, by nick
        bool show_list = false;
        std::string server{};
        std::chrono::steady_clock::time_point last_auto_reply{};

        /** At most one automatic reply per second, so others cannot push us over the rate limit. */
        void auto_reply(const Bytes &to, Kind kind)
        {
            const auto now = std::chrono::steady_clock::now();
            if (now - last_auto_reply < std::chrono::seconds(1))
                return;
            last_auto_reply = now;
            transmit(to, kind);
        }

        /** Redraws the side panel: contacts and pending requests. */
        void refresh()
        {
            std::vector<Console::Row> rows;
            for (const auto &[name, id] : profile.contacts)
            {
                const bool on = online.count(name) && online.at(name);
                rows.push_back({(on ? "● " : "○ ") + name, on ? 'g' : 'd'});
            }
            if (rows.empty())
                rows.push_back({"use /add <nick> <id>", 'd'});
            if (!pending.empty())
                rows.push_back({"REQUESTS", 't'});
            for (const Pending &item : pending)
                rows.push_back({"[" + std::to_string(item.number) + "] " +
                                    (name_of(item.id) != Identity::to_hex(item.id.data()) ? name_of(item.id)
                                                                                          : "? " + item.claimed),
                                'y'});
            const std::string id = Identity::to_hex(my_id().data());
            Console::set_sidebar({nick, server, id}, rows);
        }

        /** Asks the server which contacts are online. */
        void query()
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
            if (!queried.empty())
                link.send(Type::Query, ids);
        }
        E2E::Session session{};
        E2E::Offer offer{}; // our pending request
        std::vector<Pending> pending{};
        int next_number = 1;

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
            link.send(Type::Send, payload);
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

        std::vector<Pending>::iterator find_pending(const Bytes &id)
        {
            return std::find_if(pending.begin(), pending.end(), [&id](const Pending &item)
                                { return item.id == id; });
        }

        void drop_pending(const Bytes &id)
        {
            if (const auto found = find_pending(id); found != pending.end())
                pending.erase(found);
            if (pending.empty())
                next_number = 1;
        }

        std::string describe(const Pending &item) const
        {
            const bool known = name_of(item.id) != Identity::to_hex(item.id.data());
            const std::string who = known ? name_of(item.id) : "unknown, calls itself \"" + item.claimed + "\"";
            return "[" + std::to_string(item.number) + "] " + who + "\n    ID " + Identity::to_hex(item.id.data());
        }

        void list_requests() const
        {
            if (pending.empty())
                Console::print("[*] No pending requests.");
            for (const Pending &item : pending)
                Console::print(describe(item));
        }

        /** Request number, contact nick or full ID. Empty if nothing matches. */
        Bytes pick(const std::string &text) const
        {
            if (!text.empty() && text.size() <= 4 && text.find_first_not_of("0123456789") == std::string::npos)
            {
                for (const Pending &item : pending)
                    if (item.number == std::stoi(text))
                        return item.id;
            }
            const auto found = profile.contacts.find(text);
            return found != profile.contacts.end() ? found->second : Identity::from_hex(text);
        }

        /** Tells the person we were calling that we gave up. */
        void cancel_call()
        {
            if (calling.empty())
                return;
            transmit(calling, Kind::Cancel);
            calling.clear();
            offer = {};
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
                               "/requests           list pending chat requests\n"
                               "/accept [n|nick|id] accept a request\n"
                               "/deny [n|nick|id]   decline a request\n"
                               "/cancel             stop waiting for an answer\n"
                               "/leave              leave the chat\n"
                               "/block [n|nick|id]  ignore someone\n"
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
                    if (!peer.empty())
                        Console::rename_peer(name_of(peer));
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
                        Console::rename_peer(name_of(peer));
                    Console::print("[*] " + rest + " removed.");
                }
            }
            else if (word == "/contacts")
            {
                if (profile.contacts.empty())
                    return Console::print("[*] No contacts yet. Use /add.");
                show_list = !Console::has_sidebar();
                online.clear();
                query();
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
                    if (calling != id)
                        cancel_call();
                    calling = id;
                    offer = E2E::offer(profile.key, my_id(), id, nick);
                    transmit(id, Kind::Request, offer.message);
                    Console::print("[*] Waiting for " + name_of(id) + "...");
                }
            }
            else if (word == "/requests")
                list_requests();
            else if (word == "/cancel")
            {
                if (calling.empty())
                    Console::print("[!] You are not waiting for anyone.");
                else
                {
                    cancel_call();
                    Console::print("[*] Request cancelled.");
                }
            }
            else if (word == "/accept" || word == "/deny")
            {
                if (pending.empty())
                    return Console::print("[!] No pending request.");
                if (rest.empty() && pending.size() > 1)
                {
                    list_requests();
                    return Console::print("[!] Choose one: " + word + " <number>");
                }
                const Bytes id = rest.empty() ? pending.front().id : pick(rest);
                const auto found = find_pending(id);
                if (found == pending.end())
                    Console::print("[!] No request matches. See /requests.");
                else if (word == "/deny")
                {
                    transmit(id, Kind::Deny);
                    drop_pending(id);
                    Console::print("[*] Declined " + label(id) + ".");
                }
                else if (!peer.empty())
                    Console::print("[!] /leave the current chat first.");
                else
                {
                    const Bytes answer = E2E::accept(profile.key, my_id(), id, found->request, session);
                    if (calling != id)
                        cancel_call();
                    calling.clear();
                    offer = {};
                    transmit(id, Kind::Accept, answer);
                    drop_pending(id);
                    set_peer(id);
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
                const Bytes id = !rest.empty()                             ? pick(rest)
                                 : word == "/block" && pending.size() == 1 ? pending.front().id
                                                                           : Bytes{};
                if (id.empty())
                    Console::print("[!] Usage: " + word + " <number|nick|id>");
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
                    drop_pending(id);
                    if (id == calling)
                        cancel_call(); // also tells them and wipes our temporary keys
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
                for (std::size_t i = 0; i < data.size(); ++i)
                    online[queried[i]] = data[i] != 0;
                // Without the side panel, /contacts prints the list instead.
                if (show_list)
                    for (const auto &[name, state] : online)
                        Console::print(name + (state ? "  online" : "  offline"));
                show_list = false;
                refresh();
                return;
            }
            if (data.size() < Protocol::ID_SIZE)
                return;

            const Bytes from(data.begin(), data.begin() + Protocol::ID_SIZE);
            if (type == Type::Offline)
            {
                // Ignore notices about people we are not dealing with.
                if (from != peer && from != calling && find_pending(from) == pending.end())
                    return;
                if (from == calling)
                {
                    calling.clear();
                    offer = {};
                }
                drop_pending(from);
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
                const auto found = find_pending(from);
                if (found == pending.end() && pending.size() >= MAX_PENDING)
                    return auto_reply(from, Kind::Deny);
                std::string claimed;
                if (!E2E::check_offer(content, from, my_id(), claimed))
                    return Console::print("[!] Dropped a chat request with an invalid signature.");
                claimed = Console::sanitize(claimed).substr(0, Protocol::ID_SIZE);
                if (found != pending.end())
                {
                    found->request = content; // same person asking again
                    found->claimed = claimed;
                    return;
                }
                pending.push_back({next_number++, from, content, claimed});
                Console::print("[?] Chat request " + describe(pending.back()) + "\n    /accept, /deny or /block " +
                               std::to_string(pending.back().number));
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
            else if (kind == Kind::Accept && from != peer)
                auto_reply(from, Kind::Cancel); // too late...
            else if (kind == Kind::Cancel)
            {
                if (find_pending(from) != pending.end())
                {
                    drop_pending(from);
                    Console::print("[*] " + label(from) + " cancelled the request.");
                }
                else if (from == peer && !session.heard())
                {
                    set_peer({});
                    Console::print("[!] The request had expired. Chat closed.");
                }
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

    asio::awaitable<void> ping_loop(Link &link)
    {
        asio::steady_timer timer(link.stream.get_executor());
        for (;;)
        {
            timer.expires_after(std::chrono::seconds(20));
            co_await timer.async_wait(asio::use_awaitable);
            link.send(Type::Ping);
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
        const Bytes public_key = Identity::public_bytes(profile.key);

        std::cout << '\n'
                  << Console::paint("90", "  Connecting to " + host + ":" + port + "...") << std::endl;

        asio::io_context io(1);
        // The certificate is self-signed: it is trusted only by its fingerprint.
        asio::ssl::context tls(asio::ssl::context::tls_client);
        SSL_CTX_set_min_proto_version(tls.native_handle(), TLS1_3_VERSION);
        Stream socket(io, tls);
        tcp::resolver resolver(io);
        asio::error_code error;
        const auto endpoints = resolver.resolve(host, port, error);
        if (!error)
            asio::connect(socket.lowest_layer(), endpoints, error);
        if (error)
        {
            std::cerr << "Could not reach the server at " << host << ":" << port << ".\n"
                      << "Check that it is running and that client.ini is correct.\n";
            return 1;
        }
        socket.handshake(asio::ssl::stream_base::client, error);
        if (error)
        {
            std::cerr << "Could not open a secure connection to " << host << ":" << port << ".\n"
                      << "Possible causes:\n"
                      << "  - too many connections from your network (server limit per IP)\n"
                      << "  - the server is full\n"
                      << "  - the server is running a different version\n";
            return 1;
        }

        const std::unique_ptr<X509, decltype(&X509_free)> certificate(
            SSL_get1_peer_certificate(socket.native_handle()), &X509_free);
        const std::string received = fingerprint_of(certificate.get());
        if (normalize_fingerprint(expected) != normalize_fingerprint(received))
        {
            std::cerr << (expected.empty() ? "No fingerprint in client.ini.\n"
                                           : "WARNING: the server certificate does not match client.ini.\n")
                      << "Ask the server owner for the correct fingerprint.\n"
                      << "No application data or login credentials were sent.\n";
            return 1;
        }

        Bytes hello{Protocol::VERSION};
        hello.insert(hello.end(), public_key.begin(), public_key.end());
        send_frame(socket, Type::Hello, hello);

        const Bytes challenge = read_frame(socket);
        if (static_cast<Type>(challenge[0]) != Type::Challenge || challenge.size() != 1 + Protocol::NONCE_SIZE)
            throw std::runtime_error("the server did not send a challenge (old version?)");
        send_frame(socket, Type::Auth,
                   Identity::sign(profile.key, Identity::login_message(received, challenge.data() + 1)));
        if (static_cast<Type>(read_frame(socket)[0]) != Type::Welcome)
            throw std::runtime_error("login refused (is this profile already online?)");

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