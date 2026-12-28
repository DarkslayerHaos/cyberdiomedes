/**
 * @file console.hpp
 * @brief Terminal input and output with a root-shell style prompt.
 */
#ifndef DIOMEDES_CLIENT_CONSOLE_HPP
#define DIOMEDES_CLIENT_CONSOLE_HPP

#include <string>

namespace Console
{
    void init();
    /** Shell prompt outside a chat: diomedes@user:~# */
    void set_shell_prompt(const std::string &user);
    /** Plain "> " prompt while chatting. The peer goes to the window title. */
    void set_chat_prompt(const std::string &peer);
    /** Prints "HH:MM name | text". The width aligns the names. */
    void message(const std::string &name, std::size_t width, const std::string &text, bool own);
    /** Prints "name | online" or "name | offline" for the contact list. */
    void status(const std::string &name, std::size_t width, bool online);
    /** Erases the line just typed, so it can be printed again as a message. */
    void erase_input(const std::string &line);
    void prompt();
    /** Prints a line without losing the prompt. Safe to call from any thread. */
    void print(const std::string &line);
    /** @return false on end of input. The line is UTF-8. */
    bool read_line(std::string &line);
    /** Reads a line without showing it. */
    bool read_password(const std::string &label, std::string &password);
    /** Removes control characters, so remote text cannot drive the terminal. */
    std::string sanitize(const std::string &text);
}

#endif
