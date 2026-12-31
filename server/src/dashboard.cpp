#include "dashboard.hpp"
#include "banner.hpp"
#include "log.hpp"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <vector>

#ifdef _WIN32
#include <psapi.h>
#else
#include <sys/ioctl.h>
#endif

namespace
{
    bool enabled = false;

    // Widths count UTF-8 code points (every character used here takes one column).
    std::size_t width_of(const std::string &text)
    {
        return std::count_if(text.begin(), text.end(), [](char byte)
                             { return (static_cast<unsigned char>(byte) & 0xc0) != 0x80; });
    }

    /** Cuts or pads plain text to exactly the given number of columns. */
    std::string fit(const std::string &text, std::size_t width)
    {
        std::string out;
        std::size_t used = 0;
        for (std::size_t i = 0; i < text.size(); ++i)
        {
            if ((static_cast<unsigned char>(text[i]) & 0xc0) != 0x80 && used++ == width)
                break;
            out += text[i];
        }
        return out + std::string(width - std::min(width, width_of(out)), ' ');
    }

    std::string repeat(const std::string &piece, std::size_t count)
    {
        std::string out;
        while (count--)
            out += piece;
        return out;
    }

    void size_of_terminal(std::size_t &columns, std::size_t &rows)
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

    std::string memory_usage()
    {
        double megabytes = 0;
#ifdef _WIN32
        PROCESS_MEMORY_COUNTERS counters{};
        if (GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
            megabytes = counters.WorkingSetSize / 1048576.0;
#else
        std::ifstream status("/proc/self/status");
        for (std::string word; status >> word;)
            if (word == "VmRSS:" && status >> megabytes)
                megabytes /= 1024.0;
#endif
        char text[16];
        std::snprintf(text, sizeof(text), "%.1f MB", megabytes);
        return text;
    }

    std::string clock_text(long long seconds)
    {
        char text[32];
        std::snprintf(text, sizeof(text), "%02lldh %02lldm %02llds",
                      seconds / 3600, seconds / 60 % 60, seconds % 60);
        return text;
    }

    /** A rounded box with a title. Rows are "label value" pairs. */
    std::vector<std::string> box(const std::string &title, const std::vector<std::string> &rows, std::size_t width)
    {
        const std::size_t inner = width - 2;
        std::vector<std::string> lines;
        lines.push_back(Banner::paint("38;5;39", "╭ ") + Banner::paint("1;96", title) +
                        Banner::paint("38;5;39", " " + repeat("─", inner - width_of(title) - 2) + "╮"));
        for (const auto &row : rows)
            lines.push_back(Banner::paint("38;5;39", "│") + fit(" " + row, inner) + Banner::paint("38;5;39", "│"));
        lines.push_back(Banner::paint("38;5;39", "╰" + repeat("─", inner) + "╯"));
        return lines;
    }
}

namespace Dashboard
{
    void open()
    {
        if (!log_colors())
            return;
#ifdef _WIN32
        SetConsoleOutputCP(CP_UTF8);
#endif
        enabled = true;
        // Alternate screen, hidden cursor.
        std::cout << "\033[?1049h\033[?25l" << std::flush;
    }

    void close()
    {
        if (!enabled)
            return;
        enabled = false;
        std::cout << "\033[?25h\033[?1049l" << std::flush;
    }

    bool active() { return enabled; }

    void draw(const DashboardInfo &info)
    {
        if (!enabled)
            return;

        std::size_t columns = 0, rows = 0;
        size_of_terminal(columns, rows);
        --columns; // writing in the last column lets "clear" erase it

        std::vector<std::string> server = box("SERVER",
                                              {"Bind       " + info.bind,
                                               "Max conns  " + std::to_string(info.max_connections),
                                               "Per IP     " + (info.max_per_ip ? std::to_string(info.max_per_ip) : "no limit"),
                                               "Rate       " + std::to_string(info.max_rate) + " msg/s"},
                                              32);
        const std::vector<std::string> live = box("LIVE",
                                                  {"Uptime     " + clock_text(info.uptime.count()),
                                                   "Conns      " + std::to_string(info.connections) + " / " + std::to_string(info.max_connections),
                                                   "Memory     " + memory_usage(),
                                                   "Refused    " + std::to_string(info.refused)},
                                                  32);
        server.insert(server.end(), live.begin(), live.end());

        // Header: the banner if it fits, otherwise a single title line.
        std::vector<std::string> header;
        std::istringstream banner(Banner::text("Relay server"));
        std::size_t widest = 0;
        for (std::string line; std::getline(banner, line);)
        {
            if (line.empty())
                continue;
            widest = std::max(widest, width_of(line));
            header.push_back(line);
        }
        const bool logo = widest + 2 <= columns && header.size() + server.size() + 6 <= rows;
        if (!logo)
            header = {std::string("  Cyber Diomedes Relay server v") + Banner::APP_VERSION + " | by " + Banner::AUTHOR};
        else
        {
            for (std::size_t i = 0; i < 4; ++i)
                header[i].insert(0, "  ");
            header.insert(header.begin(), ""); // espaço acima do logo
        }
        header.push_back("  " + repeat("─", std::min<std::size_t>(65, columns - 2)));
        header.push_back(""); // espaço entre o separador e os painéis

        const bool side_by_side = columns >= 80;
        const std::size_t event_width = side_by_side ? columns - 32 : std::max<std::size_t>(columns, 32);
        const std::size_t used = header.size() + (side_by_side ? 0 : server.size());
        const std::size_t height = side_by_side ? server.size() : (rows > used + 3 ? rows - used - 1 : 3);

        const std::size_t visible = height - 2;
        const auto &events = recent_events();
        const std::size_t first = events.size() > visible ? events.size() - visible : 0;

        const std::string online = " " + std::to_string(info.online) + " online ";
        const std::size_t inner = event_width - 2;
        std::vector<std::string> panel;
        panel.push_back(Banner::paint("38;5;39", "╭ ") + Banner::paint("1;96", "EVENTS") +
                        Banner::paint("38;5;39", " " + repeat("─", inner - 8 - online.size() - 1)) +
                        Banner::paint("32", online) + Banner::paint("38;5;39", "─╮"));
        for (std::size_t i = 0; i < visible; ++i)
        {
            std::string content(inner, ' ');
            if (first + i < events.size())
            {
                // Pad the plain text first, then color the tag.
                content = fit(" " + events[first + i].text, inner);
                const auto tag = content.find('[');
                if (tag != std::string::npos && tag + 6 <= content.size())
                    content.insert(tag + 6, "\033[0m").insert(tag, level_color(events[first + i].level));
            }
            panel.push_back(Banner::paint("38;5;39", "│") + content + Banner::paint("38;5;39", "│"));
        }
        panel.push_back(Banner::paint("38;5;39", "╰" + repeat("─", inner) + "╯"));

        std::string screen = "\033[H";
        const auto add = [&screen](const std::string &line)
        { screen += "\033[2K" + line + "\n"; };
        // Logo lines get the gradient, the separator is gray. Colors go in after cutting.
        for (std::size_t i = 0; i < header.size(); ++i)
        {
            const std::string text = fit(header[i], std::min(columns, width_of(header[i])));
            const char *color = "1";
            if (i + 2 == header.size())
                color = "90";
            else if (logo && i >= 1 && i <= 4)
                color = Banner::SHADES[i - 1];
            add(Banner::paint(color, text));
        }
        if (side_by_side)
            for (std::size_t i = 0; i < panel.size(); ++i)
                add(server[i] + panel[i]);
        else
        {
            for (const auto &line : server)
                add(line);
            for (const auto &line : panel)
                add(line);
        }
        screen.pop_back(); // no final newline, so the screen never scrolls
        std::cout << screen << "\033[J" << std::flush;
    }
}
