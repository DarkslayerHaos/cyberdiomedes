#include "console.hpp"
#include "banner.hpp"

#include <algorithm>
#include <csignal>
#include <cstdlib>
#include <deque>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#else
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace
{
    std::mutex output_mutex;
    std::string prompt_text = "> ";
    bool chatting = false;
    bool colors = true;

    std::size_t characters(const std::string &text)
    {
        // UTF-8 continuation bytes do not take a column.
        return std::count_if(text.begin(), text.end(), [](char byte)
                             { return (static_cast<unsigned char>(byte) & 0xc0) != 0x80; });
    }

    std::size_t terminal_width()
    {
#ifdef _WIN32
        CONSOLE_SCREEN_BUFFER_INFO info{};
        if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info))
            return info.srWindow.Right - info.srWindow.Left + 1;
#else
        winsize size{};
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0)
            return size.ws_col;
#endif
        return 80;
    }

    struct Entry
    {
        std::string name, time, text; // name is empty for system notices
        bool own;
    };

    bool app = false;
    std::deque<Entry> entries; // memory only
    std::vector<Console::Row> sidebar;
    std::string typed, peer_name;
    Console::Status status;
    std::size_t scroll = 0;
    std::size_t cursor = 0; // byte position inside "typed"

    void terminal_size(std::size_t &columns, std::size_t &rows)
    {
        columns = 80;
        rows = 24;
#ifdef _WIN32
        CONSOLE_SCREEN_BUFFER_INFO info{};
        if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info))
        {
            columns = info.srWindow.Right - info.srWindow.Left + 1;
            rows = info.srWindow.Bottom - info.srWindow.Top + 1;
        }
#else
        winsize size{};
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0)
        {
            columns = size.ws_col;
            rows = size.ws_row;
        }
#endif
    }

    bool starts_character(char byte) { return (static_cast<unsigned char>(byte) & 0xc0) != 0x80; }

    std::size_t length(const std::string &text)
    {
        return std::count_if(text.begin(), text.end(), starts_character);
    }

    /** Splits text into lines of at most width characters, preferring spaces. */
    std::vector<std::string> wrap(const std::string &text, std::size_t width)
    {
        std::vector<std::string> lines;
        std::string line;
        std::size_t used = 0;
        for (const char byte : text)
        {
            if (byte == '\n' || (starts_character(byte) && used == width))
            {
                const auto space = byte == '\n' ? std::string::npos : line.rfind(' ');
                std::string rest;
                if (space != std::string::npos && space > width / 2)
                {
                    rest = line.substr(space + 1);
                    line.resize(space);
                }
                lines.push_back(line);
                line = rest;
                used = length(line);
                if (byte == '\n')
                    continue;
            }
            line += byte;
            used += starts_character(byte);
        }
        lines.push_back(line);
        return lines;
    }

    std::size_t next_position(const std::string &text, std::size_t position)
    {
        if (position < text.size())
            ++position;
        while (position < text.size() && !starts_character(text[position]))
            ++position;
        return position;
    }

    std::size_t previous_position(const std::string &text, std::size_t position)
    {
        if (position > 0)
            --position;
        while (position > 0 && !starts_character(text[position]))
            --position;
        return position;
    }

    enum class Move
    {
        Left,
        Right,
        Home,
        End,
        Delete
    };

    void edit(Move move)
    {
        if (move == Move::Left)
            cursor = previous_position(typed, cursor);
        else if (move == Move::Right)
            cursor = next_position(typed, cursor);
        else if (move == Move::Home)
            cursor = 0;
        else if (move == Move::End)
            cursor = typed.size();
        else
            typed.erase(cursor, next_position(typed, cursor) - cursor);
    }

    std::string pad(const std::string &text, std::size_t width)
    {
        const std::string cut = wrap(text, width).front();
        return cut + std::string(width - length(cut), ' ');
    }

    std::string repeat(const std::string &piece, std::size_t count)
    {
        std::string out;
        while (count--)
            out += piece;
        return out;
    }

    // Same blue as the logo and the server panel.
    const std::string BORDER = "\033[38;5;39m", TITLE = "\033[1;96m", RESET = "\033[0m";

    std::string top(const std::string &title, std::size_t width)
    {
        const std::string label = wrap(title, width - 5).front();
        return BORDER + "╭ " + TITLE + label + RESET + BORDER + " " + repeat("─", width - 4 - length(label)) + "╮" + RESET;
    }

    std::string bottom(std::size_t width) { return BORDER + "╰" + repeat("─", width - 2) + "╯" + RESET; }

    /** A system notice (only you see it): gray text, colored [*]/[!] tag and /commands. */
    std::string notice(const std::string &line, std::size_t width)
    {
        const std::string GRAY = "\033[90m";
        std::string out = pad(line, width);
        if (out.rfind("[*]", 0) == 0)
            return TITLE + "[*]" + RESET + GRAY + out.substr(3) + RESET;
        if (out.rfind("[!]", 0) == 0)
            return "\033[1;93m[!]" + RESET + GRAY + out.substr(3) + RESET;
        const auto start = out.find_first_not_of(' ');
        if (start != std::string::npos && out[start] == '/')
        {
            const auto end = std::min(out.find(' ', start), out.size());
            out.insert(end, RESET + GRAY).insert(start, "\033[96m");
        }
        return GRAY + out + RESET;
    }

    const char *color_of(char color)
    {
        return color == 'g' ? "\033[32m" : color == 'd' ? "\033[90m"
                                       : color == 'y'   ? "\033[33m"
                                       : color == 't'   ? "\033[1;96m"
                                                        : "";
    }

    /** Every chat or notice line, already padded to the panel width. */
    std::vector<std::string> history(std::size_t width)
    {
        std::vector<std::string> lines;
        for (std::size_t index = 0; index < entries.size(); ++index)
        {
            const Entry &entry = entries[index];
            if (entry.name.empty())
            {
                for (const auto &line : wrap(entry.text, width))
                    lines.push_back(notice(line, width));
                continue;
            }
            // Every message is its own bubble, sized to its own text. Messages in a row
            // from the same author share one name. Ours go on the right, theirs on the left.
            const std::size_t limit = std::max<std::size_t>(width * 3 / 4, 10) - 2;
            const std::string title = entry.own ? entry.time + " " + entry.name : entry.name + " " + entry.time;
            const Entry *previous = index ? &entries[index - 1] : nullptr;
            const bool first = !previous || previous->name.empty() || previous->own != entry.own ||
                               previous->time != entry.time;

            const std::vector<std::string> body = wrap(entry.text, limit);
            std::size_t widest = first ? length(title) : 0;
            for (const auto &line : body)
                widest = std::max(widest, length(line));

            const std::size_t bubble = std::min(width, widest + 2);
            const std::string margin(entry.own ? width - bubble : 0, ' ');
            const std::string rest(entry.own ? 0 : width - bubble, ' ');
            const std::string back = entry.own ? "\033[48;5;23m" : "\033[48;5;236m";
            if (first)
            {
                if (!lines.empty())
                    lines.push_back(std::string(width, ' '));
                lines.push_back(margin + back + (entry.own ? "\033[92m" : "\033[96m") + pad(" " + title, bubble) + "\033[0m" + rest);
            }
            for (const auto &line : body)
                lines.push_back(margin + back + pad(" " + line, bubble) + "\033[0m" + rest);
        }
        return lines;
    }

    /** Redraws the whole app. The caller holds output_mutex. */
    void redraw()
    {
        std::size_t columns = 0, rows = 0;
        terminal_size(columns, rows);
        columns = std::max<std::size_t>(columns, 30) - 1; // keep the last column free
        rows = std::max<std::size_t>(rows, 10);

        const bool side = columns >= 70;
        const std::size_t left = side ? 28 : 0;
        const std::size_t right = columns - left;
        // Small windows get a one-line header instead of the top box.
        const bool full = columns >= 80 && rows >= 16;
        const std::size_t height = rows - (full ? 9 : 6); // lines inside the main boxes

        const auto lines = history(right - 4);
        scroll = std::min(scroll, lines.size() > height ? lines.size() - height : 0);
        const std::size_t end = lines.size() - scroll;
        const std::size_t first = end > height ? end - height : 0;

        std::string screen = "\033[?25l\033[H";
        const auto add = [&screen](const std::string &line)
        { screen += "\033[2K" + line + "\n"; };

        if (full)
        {
            const std::string gray = "\033[90m";
            const std::size_t inner = columns - 4, note = 14; // width of the right column
            const auto row = [&](const std::string &label, const std::string &value, const char *color,
                                 const std::string &extra, const std::string &extra_color)
            {
                add(BORDER + "│ " + RESET + gray + pad(label, 9) + RESET + color + pad(value, inner - 9 - note) +
                    RESET + extra_color + pad(extra, note) + RESET + BORDER + " │" + RESET);
            };
            add(top(std::string("CyberDiomedes v") + Banner::APP_VERSION, columns));
            // USER and SERVER share the first line.
            add(BORDER + "│ " + RESET + gray + pad("USER", 9) + RESET + TITLE + pad(status.user, 20) + RESET +
                gray + pad("SERVER", 9) + RESET + pad(status.server, inner - 38 - note) + "\033[32m" +
                pad("● Connected", note) + RESET + BORDER + " │" + RESET);
            row("ID", status.id, "", "TLS 1.3 · E2E", gray);
            add(bottom(columns));
        }
        else
            add(TITLE + "CyberDiomedes" + RESET + " \033[90m" +
                wrap("│ " + status.user + " │ " + status.server + " │ ID " + status.id, columns - 14).front() + RESET);

        // CONTACTS online/total
        std::size_t on = 0, total = 0;
        for (const auto &item : sidebar)
        {
            const bool is_on = item.text.rfind("● ", 0) == 0;
            on += is_on;
            total += is_on || item.text.rfind("○ ", 0) == 0;
        }
        const std::string contacts =
            total ? "CONTACTS " + std::to_string(on) + "/" + std::to_string(total) : "CONTACTS";
        const std::string title = peer_name.empty() ? "SYSTEM" : peer_name + " · E2E";
        add((side ? top(contacts, left) : "") + top(title + (scroll ? " · scrolled" : ""), right));
        for (std::size_t i = 0; i < height; ++i)
        {
            std::string line;
            if (side)
            {
                const bool used = i < sidebar.size();
                line = BORDER + "│" + RESET + std::string(used ? color_of(sidebar[i].color) : "") +
                       pad(used ? " " + sidebar[i].text : "", left - 2) + BORDER + "│" + RESET;
            }
            line += BORDER + "│ " + RESET + (first + i < end ? lines[first + i] : std::string(right - 4, ' ')) +
                    BORDER + " │" + RESET;
            add(line);
        }
        add((side ? bottom(left) : "") + bottom(right));

        // Input box: a long line scrolls so that the cursor stays visible.
        const std::size_t room = columns - 4 - length(prompt_text);
        const std::size_t before = length(typed.substr(0, cursor));
        const std::size_t skip = before >= room ? before - room + 1 : 0;
        std::size_t begin = 0;
        for (std::size_t skipped = 0; skipped < skip; ++skipped)
            begin = next_position(typed, begin);
        const std::string visible = typed.substr(begin);
        add(BORDER + "╭" + repeat("─", columns - 2) + "╮" + RESET);
        add(BORDER + "│ " + RESET + std::string(chatting ? "" : TITLE) + prompt_text + RESET +
            pad(visible, columns - 4 - length(prompt_text)) + BORDER + " │" + RESET);
        screen += "\033[2K" + bottom(columns);
        // Put the cursor back after the typed text.
        screen += "\033[" + std::to_string(rows - 1) + ";" +
                  std::to_string(3 + length(prompt_text) + before - skip) + "H\033[?25h";
        std::cout << screen << std::flush;
    }

    std::string now_text()
    {
        const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        std::ostringstream text;
        text << std::put_time(std::localtime(&now), "%H:%M");
        return text.str();
    }

    void add_entry(Entry entry)
    {
        entries.push_back(std::move(entry));
        if (entries.size() > 500)
            entries.pop_front();
        redraw();
    }

#ifdef _WIN32
    DWORD original_mode = 0;
#else
    termios original_mode{};
#endif

    void restore_terminal()
    {
        if (!app)
            return;
        app = false;
#ifdef _WIN32
        SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), original_mode);
#else
        tcsetattr(STDIN_FILENO, TCSANOW, &original_mode);
#endif
        std::cout << "\033[?25h\033[?1049l" << std::flush;
    }

#ifdef _WIN32
    BOOL WINAPI on_close(DWORD)
    {
        restore_terminal();
        return FALSE; // continue with the default handling
    }
#else
    void on_signal(int)
    {
        restore_terminal();
        std::_Exit(130);
    }
#endif

    /** Applies one key (as UTF-8 bytes). @return true when Enter was pressed. */
    bool apply_key(const std::string &key)
    {
        if (key == "\r" || key == "\n")
            return true;
        if (key == "\b" || key == "\x7f")
        {
            const std::size_t start = previous_position(typed, cursor);
            typed.erase(start, cursor - start);
            cursor = start;
        }
        else if (static_cast<unsigned char>(key[0]) >= 0x20 && typed.size() < 4096)
        {
            typed.insert(cursor, key);
            cursor += key.size();
        }
        return false;
    }

    /** Line editor of the app: typing, backspace, paste and PageUp/PageDown. */
    bool read_app_line(std::string &line)
    {
        for (;;)
        {
#ifdef _WIN32
            static wchar_t high = 0;
            INPUT_RECORD record{};
            DWORD count = 0;
            if (!ReadConsoleInputW(GetStdHandle(STD_INPUT_HANDLE), &record, 1, &count))
                return false;
            std::lock_guard lock(output_mutex);
            if (record.EventType == KEY_EVENT && record.Event.KeyEvent.bKeyDown)
            {
                const auto &event = record.Event.KeyEvent;
                const wchar_t unit = event.uChar.UnicodeChar;
                if (event.wVirtualKeyCode == VK_PRIOR)
                    scroll += 5;
                else if (event.wVirtualKeyCode == VK_NEXT)
                    scroll -= std::min<std::size_t>(scroll, 5);
                else if (event.wVirtualKeyCode == VK_LEFT)
                    edit(Move::Left);
                else if (event.wVirtualKeyCode == VK_RIGHT)
                    edit(Move::Right);
                else if (event.wVirtualKeyCode == VK_HOME)
                    edit(Move::Home);
                else if (event.wVirtualKeyCode == VK_END)
                    edit(Move::End);
                else if (event.wVirtualKeyCode == VK_DELETE)
                    edit(Move::Delete);
                else if (unit >= 0xd800 && unit < 0xdc00)
                    high = unit;
                else if (unit != 0)
                {
                    const wchar_t pair[2] = {high, unit};
                    const bool two = unit >= 0xdc00 && unit < 0xe000 && high;
                    char bytes[8];
                    const int size = WideCharToMultiByte(CP_UTF8, 0, two ? pair : &unit, two ? 2 : 1,
                                                         bytes, sizeof(bytes), nullptr, nullptr);
                    high = 0;
                    if (size > 0 && apply_key(std::string(bytes, size)))
                        break;
                }
            }
            else if (record.EventType != WINDOW_BUFFER_SIZE_EVENT)
                continue;
            redraw();
#else
            char byte = 0;
            if (read(STDIN_FILENO, &byte, 1) != 1)
                return false;
            std::string key(1, byte);
            if (byte == '\033')
            {
                // Escape sequence: read what is already waiting.
                pollfd waiting{STDIN_FILENO, POLLIN, 0};
                while (poll(&waiting, 1, 20) > 0 && read(STDIN_FILENO, &byte, 1) == 1)
                {
                    key += byte;
                    if (key.size() > 2 && byte >= '@' && byte <= '~')
                        break;
                }
            }
            else
            {
                const auto first = static_cast<unsigned char>(byte);
                for (int more = first >= 0xf0 ? 3 : first >= 0xe0 ? 2
                                                : first >= 0xc0   ? 1
                                                                  : 0;
                     more > 0 && read(STDIN_FILENO, &byte, 1) == 1; --more)
                    key += byte;
            }
            std::lock_guard lock(output_mutex);
            if (key == "\033[5~")
                scroll += 5;
            else if (key == "\033[6~")
                scroll -= std::min<std::size_t>(scroll, 5);
            else if (key == "\033[D")
                edit(Move::Left);
            else if (key == "\033[C")
                edit(Move::Right);
            else if (key == "\033[H" || key == "\033OH" || key == "\033[1~")
                edit(Move::Home);
            else if (key == "\033[F" || key == "\033OF" || key == "\033[4~")
                edit(Move::End);
            else if (key == "\033[3~")
                edit(Move::Delete);
            else if (key[0] != '\033' && apply_key(key))
                break;
            redraw();
#endif
        }
        std::lock_guard lock(output_mutex);
        line = std::move(typed);
        typed.clear();
        cursor = 0;
        scroll = 0;
        redraw();
        return true;
    }

    void draw_prompt()
    {
        if (colors && !chatting)
            std::cout << TITLE << prompt_text << "\033[0m" << std::flush;
        else
            std::cout << prompt_text << std::flush;
    }
}

namespace Console
{
    void open_app()
    {
        if (!colors)
            return;
#ifdef _WIN32
        const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        if (!GetConsoleMode(input, &original_mode))
            return;
        SetConsoleMode(input, (original_mode | ENABLE_WINDOW_INPUT) & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT));
        SetConsoleCtrlHandler(on_close, TRUE);
#else
        if (tcgetattr(STDIN_FILENO, &original_mode) != 0)
            return;
        termios raw = original_mode;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        std::signal(SIGINT, on_signal);
        std::signal(SIGTERM, on_signal);
#endif
        std::lock_guard lock(output_mutex);
        app = true;
        std::atexit(restore_terminal);
        std::cout << "\033[?1049h\033[2J";
        redraw();
    }

    void close_app()
    {
        std::lock_guard lock(output_mutex);
        restore_terminal();
        entries.clear();
    }

    bool has_sidebar()
    {
        std::size_t columns = 0, rows = 0;
        terminal_size(columns, rows);
        return app && columns >= 71;
    }

    void set_sidebar(const Status &info, const std::vector<Row> &rows)
    {
        std::lock_guard lock(output_mutex);
        status = info;
        sidebar = rows;
        if (app)
            redraw();
    }

    void init()
    {
#ifdef _WIN32
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleTitleA("Cyber Diomedes");
        HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        colors = GetConsoleMode(output, &mode) &&
                 SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
#endif
    }

    std::string paint(const char *code, const std::string &text)
    {
        return colors ? "\033[" + std::string(code) + "m" + text + "\033[0m" : text;
    }

    std::string field(const std::string &label)
    {
        std::string padded = label;
        padded.resize(std::max<std::size_t>(label.size(), 10), ' ');
        return "  " + paint("96", "\u25b8") + " " + paint("1", padded) + " " + paint("90", ":") + " ";
    }

    void welcome()
    {
        // One shade of cyan/blue for each line of the logo.
        const char *shades[] = {"38;5;123", "38;5;81", "38;5;39", "38;5;27"};
        std::istringstream art(Banner::ART);
        std::string line;
        std::size_t shade = 0;
        std::cout << '\n';
        while (std::getline(art, line))
            if (!line.empty() && shade < 4)
                std::cout << "  " << paint(shades[shade++], line) << '\n';

        std::string rule;
        for (int i = 0; i < 65; ++i)
            rule += "\u2500";

        std::cout << "\n  " << paint("1", std::string("Client v") + Banner::APP_VERSION)
                  << paint("90", std::string("  \u2502  by ") + Banner::AUTHOR) << '\n'
                  << "  " << paint("32", "\u25cf End-to-end encrypted")
                  << paint("90", "  \u2502  No logs on disk") << '\n'
                  << "  " << paint("90", rule) << "\n\n"
                  << "  " << paint("1;96", "LOGIN")
                  << paint("90", "  Nick: a-z, 0-9, _ or -, max 16") << "\n\n";
    }

    void set_shell_prompt(const std::string &user)
    {
        std::lock_guard lock(output_mutex);
        chatting = false;
        peer_name.clear();
        // Messages of the finished chat are removed from memory.
        std::erase_if(entries, [](const Entry &entry)
                      { return !entry.name.empty(); });
        prompt_text = "diomedes@" + user + ":~# ";
        if (colors)
            std::cout << "\033]0;Cyber Diomedes\007";
    }

    void rename_peer(const std::string &name)
    {
        std::lock_guard lock(output_mutex);
        peer_name = name;
    }

    void set_chat_prompt(const std::string &peer)
    {
        std::lock_guard lock(output_mutex);
        if (peer_name != peer)
            entries.clear();
        peer_name = peer;
        chatting = true;
        prompt_text = "> ";
        if (colors)
            std::cout << "\033]0;Cyber Diomedes - @" << status.user << "\007";
    }

    void message(const std::string &name, std::size_t width, const std::string &text, bool own)
    {
        {
            std::lock_guard lock(output_mutex);
            if (app)
                return add_entry({name, now_text(), text, own});
        }
        const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        std::ostringstream line;
        {
            // std::localtime shares a buffer; only the network thread calls this.
            line << std::put_time(std::localtime(&now), "%H:%M");
        }
        const std::string time = line.str();
        const std::string padding(width > characters(name) ? width - characters(name) : 0, ' ');
        if (colors)
            print("\033[90m" + time + "\033[0m " + (own ? "\033[32m" : "\033[36m") + name + "\033[0m" +
                  padding + " \u2502 " + text);
        else
            print(time + " " + name + padding + " | " + text);
    }

    /** Prints "name | online" or "name | offline" for the contact list. */
    void erase_input(const std::string &line)
    {
        std::lock_guard lock(output_mutex);
        if (app)
            return;
        if (!colors)
            return;
        const std::size_t width = terminal_width();
        const std::size_t rows = (prompt_text.size() + characters(line) + width - 1) / width;
        std::cout << "\033[" << std::max<std::size_t>(rows, 1) << "A\r\033[J" << std::flush;
    }

    void prompt()
    {
        std::lock_guard lock(output_mutex);
        if (app)
            return redraw();
        draw_prompt();
    }

    void print(const std::string &line)
    {
        std::lock_guard lock(output_mutex);
        if (app)
            return add_entry({"", "", line, false});
        // Overwrite the current prompt line, print, then draw the prompt again.
        std::cout << '\r' << (colors ? "\033[K" : "") << line << '\n';
        draw_prompt();
    }

    bool read_line(std::string &line)
    {
        if (app)
            return read_app_line(line);
#ifdef _WIN32
        // std::getline mangles accented characters on the Windows console.
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode = 0;
        if (GetConsoleMode(input, &mode))
        {
            std::wstring wide;
            wchar_t buffer[256];
            DWORD count = 0;
            do
            {
                if (!ReadConsoleW(input, buffer, 256, &count, nullptr) || count == 0)
                    return false;
                wide.append(buffer, count);
            } while (wide.back() != L'\n');

            while (!wide.empty() && (wide.back() == L'\n' || wide.back() == L'\r'))
                wide.pop_back();

            const int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                                 nullptr, 0, nullptr, nullptr);
            line.assign(size, '\0');
            WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                line.data(), size, nullptr, nullptr);
            return true;
        }
#endif
        return static_cast<bool>(std::getline(std::cin, line));
    }

    bool read_password(const std::string &label, std::string &password)
    {
        std::cout << label << std::flush;
#ifdef _WIN32
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode = 0;
        const bool terminal = GetConsoleMode(input, &mode);
        if (terminal)
            SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT);
        const bool ok = read_line(password);
        if (terminal)
            SetConsoleMode(input, mode);
#else
        termios old{};
        const bool terminal = tcgetattr(STDIN_FILENO, &old) == 0;
        if (terminal)
        {
            termios hidden = old;
            hidden.c_lflag &= ~ECHO;
            tcsetattr(STDIN_FILENO, TCSANOW, &hidden);
        }
        const bool ok = read_line(password);
        if (terminal)
            tcsetattr(STDIN_FILENO, TCSANOW, &old);
#endif
        std::cout << '\n';
        return ok;
    }

    std::string sanitize(const std::string &text)
    {
        std::string clean;
        for (std::size_t i = 0; i < text.size(); ++i)
        {
            const auto byte = static_cast<unsigned char>(text[i]);
            if (byte < 0x20 || byte == 0x7f)
                continue;
            // C1 control characters encoded as UTF-8 (U+0080 to U+009F).
            if (byte == 0xc2 && i + 1 < text.size() && static_cast<unsigned char>(text[i + 1]) < 0xa0)
            {
                ++i;
                continue;
            }
            // Invisible characters that reorder text on screen (U+200E/F, U+202A-E, U+2066-9).
            if (byte == 0xe2 && i + 2 < text.size())
            {
                const auto second = static_cast<unsigned char>(text[i + 1]);
                const auto third = static_cast<unsigned char>(text[i + 2]);
                if ((second == 0x80 && (third == 0x8e || third == 0x8f || (third >= 0xaa && third <= 0xae))) ||
                    (second == 0x81 && third >= 0xa6 && third <= 0xa9))
                {
                    i += 2;
                    continue;
                }
            }
            clean += text[i];
        }
        return clean;
    }
}