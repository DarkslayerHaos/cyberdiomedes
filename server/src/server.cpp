#include "server.hpp"
#include "log.hpp"
#include "identity.hpp"
#include "fingerprint.hpp"

#include <openssl/rand.h>

#include <chrono>
#include <deque>
#include <string>
#include <vector>
#include <set>

using asio::ip::tcp;
using namespace std::chrono_literals;

namespace
{
    constexpr std::size_t MAX_QUEUED_BYTES = 1024 * 1024;
    constexpr auto HELLO_TIMEOUT = 10s;
    constexpr auto IDLE_TIMEOUT = 60s;
}

class Session : public std::enable_shared_from_this<Session>
{
public:
    Session(tcp::socket socket, asio::ssl::context &tls, Server &server, std::size_t number, asio::ip::address address)
        : stream_(std::move(socket), tls), timer_(stream_.get_executor()), server_(server), number_(number), address_(std::move(address)) {}

    void start()
    {
        asio::co_spawn(stream_.get_executor(), [self = shared_from_this()]()
                       { return self->run(); }, asio::detached);
    }

    void close()
    {
        asio::error_code ignored;
        stream_.lowest_layer().close(ignored);
    }

private:
    using Bytes = std::vector<unsigned char>;

    asio::awaitable<void> run()
    {
        std::string reason = "disconnected";
        try
        {
            // The handshake counts against the same limit as the login.
            arm_timer();
            asio::error_code error;
            co_await stream_.async_handshake(asio::ssl::stream_base::server,
                                             asio::redirect_error(asio::use_awaitable, error));
            if (error)
            {
                reason = "TLS handshake failed";
                ++server_.refused_;
            }
            else
                co_await read_loop(reason);
        }
        catch (const std::exception &)
        {
            // Network errors simply end the session.
        }
        timer_.cancel();
        if (timed_out_)
            reason = "timeout";

        if (registered_)
        {
            server_.online_.erase(id_);
            for (const ClientId &other : contacted_)
            {
                const auto found = server_.online_.find(other);
                if (found != server_.online_.end())
                    found->second->send(Protocol::Type::Offline, Bytes(id_.begin(), id_.end()));
            }
        }
        server_.sessions_.erase(number_);
        // Free one slot for this address (erase only one entry, not all of them).
        if (const auto slot = server_.addresses_.find(address_); slot != server_.addresses_.end())
            server_.addresses_.erase(slot);
        log_line(reason == "disconnected" ? Level::Info : Level::Warn,
                 "#" + std::to_string(number_) + " left (" + reason + ")");

        // Give pending replies (such as an error code) a chance to be sent.
        closing_ = true;
        if (!writing_)
            close();
    }

    /** Reads one frame; returns an empty vector if its length is invalid. */
    asio::awaitable<Bytes> read_frame()
    {
        std::array<unsigned char, Protocol::HEADER_SIZE> header{};
        co_await asio::async_read(stream_, asio::buffer(header), asio::use_awaitable);

        const std::size_t length = (std::size_t{header[0]} << 24) | (std::size_t{header[1]} << 16) |
                                   (std::size_t{header[2]} << 8) | std::size_t{header[3]};
        if (length == 0 || length > Protocol::MAX_BODY_SIZE)
            co_return Bytes{};

        Bytes body(length);
        co_await asio::async_read(stream_, asio::buffer(body), asio::use_awaitable);
        co_return body;
    }

    /** Closes the socket if no new frame arrives in time. */
    void arm_timer()
    {
        timer_.expires_after(registered_ ? IDLE_TIMEOUT : HELLO_TIMEOUT);
        timer_.async_wait([self = shared_from_this()](const asio::error_code &error)
                          {
                              if (!error && self->timer_.expiry() <= std::chrono::steady_clock::now())
                              {
                                  self->timed_out_ = true;
                                  self->close();
                              } });
    }

    asio::awaitable<void> read_loop(std::string &reason)
    {
        auto window_start = std::chrono::steady_clock::now();
        int frames = 0;

        for (;;)
        {
            arm_timer();
            const Bytes body = co_await read_frame();

            const auto now = std::chrono::steady_clock::now();
            if (now - window_start >= 1s)
            {
                window_start = now;
                frames = 0;
            }
            ++server_.packets_;
            if (++frames > server_.rate_limit_)
            {
                send_error(Protocol::ErrorCode::RateLimited);
                reason = "rate limit";
                co_return;
            }

            if (body.empty())
            {
                reason = "invalid frame size";
                co_return;
            }
            if (!handle(body, reason))
                co_return;
        }
    }

    /** @return false when the session must end. */
    bool handle(const Bytes &body, std::string &reason)
    {
        using Protocol::Type;
        const auto type = static_cast<Type>(body[0]);
        const unsigned char *data = body.data() + 1;
        const std::size_t size = body.size() - 1;

        if (!registered_)
            return public_key_.empty() ? handle_hello(type, data, size, reason)
                                       : handle_auth(type, data, size, reason);

        if (type == Type::Ping && size == 0)
        {
            send(Type::Pong);
            return true;
        }
        if (type == Type::Send && size >= Protocol::ID_SIZE)
        {
            relay(data, size);
            return true;
        }
        if (type == Type::Query && size % Protocol::ID_SIZE == 0 &&
            size / Protocol::ID_SIZE <= Protocol::MAX_QUERY_IDS)
        {
            answer_query(data, size);
            return true;
        }

        send_error(Protocol::ErrorCode::BadPacket);
        reason = "bad packet";
        return false;
    }

    bool fail(Protocol::ErrorCode code, const char *why, std::string &reason)
    {
        send_error(code);
        reason = why;
        if (!registered_)
            ++server_.refused_;
        return false;
    }

    bool handle_hello(Protocol::Type type, const unsigned char *data, std::size_t size, std::string &reason)
    {
        if (type != Protocol::Type::Hello || size == 0)
            return fail(Protocol::ErrorCode::BadPacket, "bad packet", reason);
        if (data[0] != Protocol::VERSION)
            return fail(Protocol::ErrorCode::BadVersion, "wrong protocol version", reason);
        if (size != 1 + Protocol::PUBLIC_KEY_SIZE)
            return fail(Protocol::ErrorCode::BadPacket, "bad packet", reason);

        public_key_.assign(data + 1, data + size);
        nonce_.resize(Protocol::NONCE_SIZE);
        if (RAND_bytes(nonce_.data(), static_cast<int>(nonce_.size())) != 1)
            return fail(Protocol::ErrorCode::AuthFailed, "random generator failed", reason);
        send(Protocol::Type::Challenge, nonce_);
        return true;
    }

    /** The client must prove it owns the private key behind its ID. */
    bool handle_auth(Protocol::Type type, const unsigned char *data, std::size_t size, std::string &reason)
    {
        if (type != Protocol::Type::Auth || size != Protocol::SIGNATURE_SIZE ||
            !Identity::verify(Identity::from_public(public_key_.data(), public_key_.size()),
                              Identity::login_message(server_.fingerprint_, nonce_.data()), data, size))
            return fail(Protocol::ErrorCode::AuthFailed, "authentication failed", reason);

        const Bytes id = Identity::make_id(public_key_);
        std::copy(id.begin(), id.end(), id_.begin());
        if (!server_.online_.emplace(id_, shared_from_this()).second)
            return fail(Protocol::ErrorCode::IdInUse, "ID already in use", reason);

        registered_ = true;
        log_line(Level::Ok, "#" + std::to_string(number_) + " authenticated");
        send(Protocol::Type::Welcome);
        return true;
    }

    void relay(const unsigned char *data, std::size_t size)
    {
        ClientId recipient{};
        std::copy(data, data + Protocol::ID_SIZE, recipient.begin());

        const auto found = server_.online_.find(recipient);
        if (found == server_.online_.end())
        {
            send(Protocol::Type::Offline, Bytes(recipient.begin(), recipient.end()));
            return;
        }

        contacted_.insert(recipient);
        found->second->contacted_.insert(id_);

        // The sender ID comes from this session, never from the packet.
        Bytes payload(id_.begin(), id_.end());
        payload.insert(payload.end(), data + Protocol::ID_SIZE, data + size);
        found->second->send(Protocol::Type::Deliver, payload);
    }

    void answer_query(const unsigned char *data, std::size_t size)
    {
        Bytes status;
        for (std::size_t offset = 0; offset < size; offset += Protocol::ID_SIZE)
        {
            ClientId id{};
            std::copy(data + offset, data + offset + Protocol::ID_SIZE, id.begin());
            status.push_back(server_.online_.count(id) ? 1 : 0);
        }
        send(Protocol::Type::Status, status);
    }

    void send_error(Protocol::ErrorCode code)
    {
        send(Protocol::Type::Error, Bytes{static_cast<unsigned char>(code)});
    }

    void send(Protocol::Type type, const Bytes &payload = {})
    {
        const std::size_t length = payload.size() + 1;
        Bytes frame{static_cast<unsigned char>(length >> 24), static_cast<unsigned char>(length >> 16),
                    static_cast<unsigned char>(length >> 8), static_cast<unsigned char>(length),
                    static_cast<unsigned char>(type)};
        frame.insert(frame.end(), payload.begin(), payload.end());

        // A client that stops reading must not make the server grow forever.
        if (queued_bytes_ + frame.size() > MAX_QUEUED_BYTES)
        {
            close();
            return;
        }
        queued_bytes_ += frame.size();
        queue_.push_back(std::move(frame));

        if (!writing_)
        {
            writing_ = true;
            asio::co_spawn(stream_.get_executor(), [self = shared_from_this()]()
                           { return self->write_loop(); }, asio::detached);
        }
    }

    asio::awaitable<void> write_loop()
    {
        try
        {
            while (!queue_.empty())
            {
                co_await asio::async_write(stream_, asio::buffer(queue_.front()), asio::use_awaitable);
                queued_bytes_ -= queue_.front().size();
                queue_.pop_front();
            }
        }
        catch (const std::exception &)
        {
            close();
        }
        writing_ = false;
        if (closing_)
            close();
    }

    asio::ssl::stream<tcp::socket> stream_;
    asio::steady_timer timer_;
    Server &server_;
    std::size_t number_;
    asio::ip::address address_;
    ClientId id_{};
    std::set<ClientId> contacted_; // memory only, never logged
    Bytes public_key_;
    Bytes nonce_;
    bool registered_ = false;
    bool writing_ = false;
    bool closing_ = false;
    bool timed_out_ = false;
    std::deque<Bytes> queue_;
    std::size_t queued_bytes_ = 0;
};

Server::Server(asio::io_context &io, const ServerConfig &config, asio::ssl::context &tls)
    : acceptor_(io, tcp::endpoint(asio::ip::make_address(config.bind), config.port)),
      tls_(tls),
      max_connections_(config.max_connections),
      max_per_ip_(config.max_per_ip),
      rate_limit_(config.rate_limit)
{
    fingerprint_ = fingerprint_of(SSL_CTX_get0_certificate(tls.native_handle()));
}

asio::awaitable<void> Server::run()
{
    while (acceptor_.is_open())
    {
        asio::error_code error;
        tcp::socket socket = co_await acceptor_.async_accept(asio::redirect_error(asio::use_awaitable, error));
        if (error)
        {
            if (!acceptor_.is_open())
                break;
            log_line(Level::Fail, "accept failed: " + error.message());
            asio::steady_timer pause(acceptor_.get_executor(), 1s);
            co_await pause.async_wait(asio::use_awaitable);
            continue;
        }

        if (sessions_.size() >= max_connections_)
        {
            ++refused_;
            log_line(Level::Warn, "connection refused (server full)");
            continue;
        }

        const auto endpoint = socket.remote_endpoint(error);
        if (error)
            continue; // the client is already gone
        const asio::ip::address address = endpoint.address();
        if (max_per_ip_ != 0 && addresses_.count(address) >= max_per_ip_)
        {
            ++refused_;
            log_line(Level::Warn, "connection refused (too many from one address)");
            continue;
        }

        const std::size_t number = next_number_++;
        log_line(Level::Info, "#" + std::to_string(number) + " connected");

        auto session = std::make_shared<Session>(std::move(socket), tls_, *this, number, address);
        addresses_.insert(address);
        sessions_.emplace(number, session);
        session->start();
    }
}

void Server::fill(DashboardInfo &info) const
{
    info.max_connections = max_connections_;
    info.max_per_ip = max_per_ip_;
    info.max_rate = rate_limit_;
    info.connections = sessions_.size();
    info.online = online_.size();
    info.refused = refused_;
    info.packets = packets_;
}

void Server::stop()
{
    asio::error_code ignored;
    acceptor_.close(ignored);
    for (const auto &[number, weak] : sessions_)
    {
        if (const auto session = weak.lock())
            session->close();
    }
}
