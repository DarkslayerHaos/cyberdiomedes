/**
 * @file chat.hpp
 * @brief Chat state: requests, the current conversation and contacts online.
 */

#ifndef DIOMEDES_CHAT_HPP
#define DIOMEDES_CHAT_HPP

#include <atomic>
#include <chrono>
#include <map>
#include <string>
#include <vector>

#include "network.hpp"
#include "profile.hpp"
#include "session.hpp"

using Identity::Bytes;

constexpr std::size_t MAX_MESSAGE_SIZE = 4096;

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
    Bytes last_answer{}; // the Accept we sent, so a late Cancel can be checked
    E2E::Session session{};
    E2E::Offer offer{}; // our pending request
    std::vector<Pending> pending{};
    int next_number = 1;
    Bytes my_id() const { return Identity::make_id(Identity::public_bytes(profile.key)); }

    /** Sends a signed Deny or Cancel about a request or an answer. */
    void refuse(const Bytes &to, Kind kind, const Bytes &reference);
    /** At most one automatic reply per second, so others cannot push us over the rate limit. */
    void auto_reply(const Bytes &to, Kind kind, const Bytes &reference);
    /** Redraws the side panel: contacts and pending requests. */
    void refresh();
    /** Asks the server which contacts are online. */
    void query();
    std::string name_of(const Bytes &id) const;
    void transmit(const Bytes &to, Kind kind, const Bytes &data = {});
    void set_peer(const Bytes &id);
    /** Contact name, or the start of the ID for unknown people. */
    std::string label(const Bytes &id) const;
    void show_message(const std::string &text, bool own);
    std::vector<Pending>::iterator find_pending(const Bytes &id);
    void drop_pending(const Bytes &id);
    std::string describe(const Pending &item) const;
    void list_requests() const;
    /** Request number, contact nick or full ID. Empty if nothing matches. */
    Bytes pick(const std::string &text) const;
    /** Tells the person we were calling that we gave up. */
    void cancel_call();
    void command(const std::string &line);
    void receive(const Bytes &body);
};

#endif
