/**
 * @file commands.cpp
 * @brief What the person types: /commands and chat messages.
 */
#include "chat.hpp"

#include <algorithm>

#include "config.hpp"
#include "console.hpp"

using Identity::Bytes;
using Protocol::Type;

void Chat::command(const std::string &line)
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
            refuse(id, Kind::Deny, found->request);
            drop_pending(id);
            Console::print("[*] Declined " + label(id) + ".");
        }
        else if (!peer.empty())
            Console::print("[!] /leave the current chat first.");
        else if (calling == id && my_id() < id)
            Console::print("[!] You are both calling each other. Wait for them to accept.");
        else
        {
            const Bytes answer = E2E::accept(profile.key, my_id(), id, found->request, session);
            if (calling != id)
                cancel_call();
            calling.clear();
            offer = {};
            last_answer = answer;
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
