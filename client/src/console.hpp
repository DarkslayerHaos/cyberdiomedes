/**
 * @file console.hpp
 * @brief Terminal input and output with a root-shell style prompt.
 */
#ifndef DIOMEDES_CLIENT_CONSOLE_HPP
#define DIOMEDES_CLIENT_CONSOLE_HPP

#include <string>
#include <vector>

namespace Console
{
    void init();
    /** Wraps text in an ANSI color code. Plain text if the terminal has no colors. */
    std::string paint(const char *code, const std::string &text);
    /** Login field label, for example "  > password   ". */
    std::string field(const std::string &label);
    /** Start screen of the client: logo, credits and the login header. */
    void welcome();
    /** One line of the side panel. color: 'g' online, 'd' dim, 'y' attention, 't' title. */
    struct Row
    {
        std::string text;
        char color;
    };
    /** Switches to the full-screen app. Does nothing if this is not a terminal. */
    void open_app();
    /** Restores the normal screen; nothing from the chat stays in it. */
    void close_app();
    /** @return true while the side panel is on screen. */
    bool has_sidebar();
    /** Data shown in the top box. */
    struct Status
    {
        std::string user, server, id;
    };
    void set_sidebar(const Status &status, const std::vector<Row> &rows);
    /** Shell prompt outside a chat: diomedes@user:~# */
    void set_shell_prompt(const std::string &user);
    /** Plain "> " prompt while chatting. The peer goes to the window title. */
    void set_chat_prompt(const std::string &peer);
    void rename_peer(const std::string &name);
    /** Prints "HH:MM name | text". The width aligns the names. */
    void message(const std::string &name, std::size_t width, const std::string &text, bool own);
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