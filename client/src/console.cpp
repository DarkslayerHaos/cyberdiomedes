#include "console.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#else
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

    void draw_prompt()
    {
        if (colors && !chatting)
            std::cout << "\033[1;31m" << prompt_text << "\033[0m" << std::flush;
        else
            std::cout << prompt_text << std::flush;
    }
}

namespace Console
{
    void init()
    {
#ifdef _WIN32
        SetConsoleOutputCP(CP_UTF8);
        HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        colors = GetConsoleMode(output, &mode) &&
                 SetConsoleMode(output, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
#endif
    }

    void set_shell_prompt(const std::string &user)
    {
        std::lock_guard lock(output_mutex);
        chatting = false;
        prompt_text = "diomedes@" + user + ":~# ";
        if (colors)
            std::cout << "\033]0;Cyber Diomedes\007";
    }

    void set_chat_prompt(const std::string &peer)
    {
        std::lock_guard lock(output_mutex);
        chatting = true;
        prompt_text = "> ";
        if (colors)
            std::cout << "\033]0;Cyber Diomedes - " << peer << "\007";
    }

    void message(const std::string &name, std::size_t width, const std::string &text, bool own)
    {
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
    void status(const std::string &name, std::size_t width, bool online)
    {
        const std::string padding(width > name.size() ? width - name.size() : 0, ' ');
        const std::string state = online ? "online" : "offline";
        if (colors)
            print("\033[36m" + name + "\033[0m" + padding + " \u2502 " +
                  (online ? "\033[32m" : "\033[90m") + state + "\033[0m");
        else
            print(name + padding + " | " + state);
    }

    void erase_input(const std::string &line)
    {
        std::lock_guard lock(output_mutex);
        if (!colors)
            return;
        const std::size_t width = terminal_width();
        const std::size_t rows = (prompt_text.size() + characters(line) + width - 1) / width;
        std::cout << "\033[" << std::max<std::size_t>(rows, 1) << "A\r\033[J" << std::flush;
    }

    void prompt()
    {
        std::lock_guard lock(output_mutex);
        draw_prompt();
    }

    void print(const std::string &line)
    {
        std::lock_guard lock(output_mutex);
        // Overwrite the current prompt line, print, then draw the prompt again.
        std::cout << '\r' << (colors ? "\033[K" : "") << line << '\n';
        draw_prompt();
    }

    bool read_line(std::string &line)
    {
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
            clean += text[i];
        }
        return clean;
    }
}
