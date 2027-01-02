# Cyber Diomedes: relay server and console client

# Compiler
CXX = g++

# Source files
SERVER_SRCS = server/main.cpp server/src/config.cpp server/src/server.cpp server/src/dashboard.cpp server/src/tls.cpp
CLIENT_SRCS = client/main.cpp client/src/chat.cpp client/src/commands.cpp client/src/config.cpp client/src/console.cpp client/src/network.cpp client/src/profile.cpp client/src/session.cpp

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
    RES = assets/resources.res

    # Put each function and variable in its own section, so unused ones can be removed
    CXXFLAGS += -D_WIN32_WINNT=0x0A00 -DSODIUM_STATIC -ffunction-sections -fdata-sections

    # Static binary, without unused sections and symbols
    LDFLAGS = -static -Wl,--gc-sections,--strip-all

    # Libraries (order matters: libssl before libcrypto)
    LIBS = -lsodium -lssl -lcrypto -lws2_32 -lmswsock -lcrypt32 -lpsapi -lbcrypt
else
    SERVER = diomedes-server
    CLIENT = diomedes-client
    RES =
    LDFLAGS =
    LIBS = -lsodium -lssl -lcrypto -pthread -ldl
endif

all: $(SERVER) $(CLIENT)

# Relay server
$(SERVER): $(SERVER_SRCS) $(RES) $(wildcard server/src/*.hpp common/include/*.hpp)
	@echo "[!] Building $(SERVER)..."
	$(CXX) $(SERVER_SRCS) $(RES) -o $@ $(CXXFLAGS) $(LDFLAGS) $(LIBS)

# Console client
$(CLIENT): $(CLIENT_SRCS) $(RES) $(wildcard client/src/*.hpp common/include/*.hpp)
	@echo "[!] Building $(CLIENT)..."
	$(CXX) $(CLIENT_SRCS) $(RES) -o $@ $(CXXFLAGS) $(LDFLAGS) $(LIBS)

# Compile resources
assets/resources.res: $(ICON) $(wildcard assets/*.ico)
	@echo "[!] Compiling resources..."
	windres $(ICON) -O coff -o $@

clean:
	@echo "[!] Cleaning..."
	rm -f $(SERVER) $(CLIENT) $(RES)

.PHONY: all clean