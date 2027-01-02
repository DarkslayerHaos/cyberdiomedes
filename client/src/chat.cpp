/**
 * @file chat.cpp
 * @brief Chat state and everything that arrives from the server.
 */
#include "chat.hpp"

#include <algorithm>

#include "config.hpp"
#include "console.hpp"

using Identity::Bytes;
using Protocol::Type;

void Chat::refuse(const Bytes &to, Kind kind, const Bytes &reference)
{
    const char *label = kind == Kind::Deny ? "CD-deny" : "CD-cancel";
    transmit(to, kind, E2E::proof(profile.key, label, my_id(), to, reference));
}

void Chat::auto_reply(const Bytes &to, Kind kind, const Bytes &reference)
{
    const auto now = std::chrono::steady_clock::now();
    if (now - last_auto_reply < std::chrono::seconds(1))
        return;
    last_auto_reply = now;
    refuse(to, kind, reference);
}

void Chat::refresh()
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

void Chat::query()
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

std::string Chat::name_of(const Bytes &id) const
{
    for (const auto &[name, contact] : profile.contacts)
        if (contact == id)
            return name;
    return Identity::to_hex(id.data());
}

void Chat::transmit(const Bytes &to, Kind kind, const Bytes &data)
{
    Bytes payload = to;
    payload.push_back(static_cast<unsigned char>(kind));
    payload.insert(payload.end(), data.begin(), data.end());
    link.send(Type::Send, payload);
}

void Chat::set_peer(const Bytes &id)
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

std::string Chat::label(const Bytes &id) const
{
    const std::string name = name_of(id);
    return name == Identity::to_hex(id.data()) ? name.substr(0, 8) : name;
}

void Chat::show_message(const std::string &text, bool own)
{
    const std::string other = label(peer);
    const std::size_t width = std::max<std::size_t>(other.size(), 3);
    Console::message(own ? "you" : other, width, text, own);
}

std::vector<Pending>::iterator Chat::find_pending(const Bytes &id)
{
    return std::find_if(pending.begin(), pending.end(), [&id](const Pending &item)
                        { return item.id == id; });
}

void Chat::drop_pending(const Bytes &id)
{
    if (const auto found = find_pending(id); found != pending.end())
        pending.erase(found);
    if (pending.empty())
        next_number = 1;
}

std::string Chat::describe(const Pending &item) const
{
    const bool known = name_of(item.id) != Identity::to_hex(item.id.data());
    const std::string who = known ? name_of(item.id) : "unknown, calls itself \"" + item.claimed + "\"";
    return "[" + std::to_string(item.number) + "] " + who + "\n    ID " + Identity::to_hex(item.id.data());
}

void Chat::list_requests() const
{
    if (pending.empty())
        Console::print("[*] No pending requests.");
    for (const Pending &item : pending)
        Console::print(describe(item));
}

Bytes Chat::pick(const std::string &text) const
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

void Chat::cancel_call()
{
    if (calling.empty())
        return;
    refuse(calling, Kind::Cancel, offer.message);
    calling.clear();
    offer = {};
}

void Chat::receive(const Bytes &body)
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
            return auto_reply(from, Kind::Deny, content);
        std::string claimed;
        if (!E2E::check_offer(content, from, my_id(), claimed))
            return Console::print("[!] Dropped an invalid or expired chat request (check both clocks).");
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
        drop_pending(from); // their own request is void now that they accepted ours
        set_peer(from);
        Console::print("[*] " + name_of(from) + " accepted. Secure chat started.");
    }
    else if (kind == Kind::Accept && from != peer)
        auto_reply(from, Kind::Cancel, content); // too late: we are no longer waiting
    else if (kind == Kind::Cancel)
    {
        if (const auto found = find_pending(from); found != pending.end())
        {
            if (!E2E::check_proof(content, "CD-cancel", from, my_id(), found->request))
                return;
            drop_pending(from);
            Console::print("[*] " + label(from) + " cancelled the request.");
        }
        else if (from == peer && !session.heard() &&
                 E2E::check_proof(content, "CD-cancel", from, my_id(), last_answer))
        {
            set_peer({});
            Console::print("[!] The request had expired. Chat closed.");
        }
    }
    else if (kind == Kind::Deny && from == calling &&
             E2E::check_proof(content, "CD-deny", from, my_id(), offer.message))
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
