CXX = g++
CXXFLAGS = -std=c++20 -Wall -Wextra -O2 -fstack-protector-strong -Icommon/include -DASIO_STANDALONE

SERVER_SRCS = server/main.cpp server/src/config.cpp server/src/server.cpp server/src/dashboard.cpp server/src/tls.cpp
CLIENT_SRCS = client/main.cpp client/src/console.cpp client/src/profile.cpp client/src/session.cpp

ifeq ($(OS),Windows_NT)
    SERVER = diomedes-server.exe
    CLIENT = diomedes-client.exe
    CXXFLAGS += -D_WIN32_WINNT=0x0A00 -DSODIUM_STATIC
    CXXFLAGS += -ffunction-sections -fdata-sections
    LDFLAGS = -static -Wl,--gc-sections,--strip-all
    LIBS = -lsodium -lssl -lcrypto -lws2_32 -lmswsock -lcrypt32 -lpsapi -lbcrypt
else
    SERVER = diomedes-server
    CLIENT = diomedes-client
    LDFLAGS =
    LIBS = -lsodium -lssl -lcrypto -pthread -ldl
endif

all: $(SERVER) $(CLIENT)

$(SERVER): $(SERVER_SRCS) $(wildcard server/src/*.hpp common/include/*.hpp)
	$(CXX) $(SERVER_SRCS) -o $@ $(CXXFLAGS) $(LDFLAGS) $(LIBS)

$(CLIENT): $(CLIENT_SRCS) $(wildcard client/src/*.hpp common/include/*.hpp)
	$(CXX) $(CLIENT_SRCS) -o $@ $(CXXFLAGS) $(LDFLAGS) $(LIBS)

clean:
	rm -f $(SERVER) $(CLIENT)

.PHONY: all clean