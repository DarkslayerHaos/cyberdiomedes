# Cyber Diomedes: relay server and console client

# Compiler
CXX = g++

# Source files
SERVER_SRCS = server/main.cpp server/src/config.cpp server/src/server.cpp server/src/dashboard.cpp server/src/tls.cpp
CLIENT_SRCS = client/main.cpp client/src/chat.cpp client/src/commands.cpp client/src/config.cpp \
              client/src/console.cpp client/src/network.cpp client/src/profile.cpp client/src/session.cpp

# Resources (application icon, Windows only)
ICON = assets/resources.rc

# Compiler flags
CXXFLAGS = -std=c++20 \
           -Wall \
           -Wextra \
           -O2 \
           -fstack-protector-strong \
           -Icommon/include \
           -DASIO_STANDALONE

# Platform settings
ifeq ($(OS),Windows_NT)
    SERVER = diomedes-server.exe
    CLIENT = diomedes-client.exe
    SERVER_RES = assets/server.res
    CLIENT_RES = assets/client.res

    # Put each function and variable in its own section, so unused ones can be removed
    CXXFLAGS += -D_WIN32_WINNT=0x0A00 -DSODIUM_STATIC -ffunction-sections -fdata-sections

    # Static binary, without unused sections and symbols
    LDFLAGS = -static -Wl,--gc-sections,--strip-all

    # Libraries (order matters: libssl before libcrypto)
    LIBS = -lsodium -lssl -lcrypto -lws2_32 -lmswsock -lcrypt32 -lpsapi -lbcrypt
else
    SERVER = diomedes-server
    CLIENT = diomedes-client
    SERVER_RES =
    CLIENT_RES =
    LDFLAGS =
    LIBS = -lsodium -lssl -lcrypto -pthread -ldl
endif

all: $(SERVER) $(CLIENT)

# Relay server
$(SERVER): $(SERVER_SRCS) $(SERVER_RES) $(wildcard server/src/*.hpp common/include/*.hpp)
	@echo "[!] Building $(SERVER)..."
	$(CXX) $(SERVER_SRCS) $(SERVER_RES) -o $@ $(CXXFLAGS) $(LDFLAGS) $(LIBS)

# Console client
$(CLIENT): $(CLIENT_SRCS) $(CLIENT_RES) $(wildcard client/src/*.hpp common/include/*.hpp)
	@echo "[!] Building $(CLIENT)..."
	$(CXX) $(CLIENT_SRCS) $(CLIENT_RES) -o $@ $(CXXFLAGS) $(LDFLAGS) $(LIBS)

# Compile resources
assets/server.res: $(ICON) $(wildcard assets/*.ico)
	@echo "[!] Compiling server resources..."
	windres -DIS_SERVER $(ICON) -O coff -o $@

assets/client.res: $(ICON) $(wildcard assets/*.ico)
	@echo "[!] Compiling client resources..."
	windres $(ICON) -O coff -o $@

clean:
	@echo "[!] Cleaning..."
	rm -f $(SERVER) $(CLIENT) $(SERVER_RES) $(CLIENT_RES)

.PHONY: all clean