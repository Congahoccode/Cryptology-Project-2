# SecureNotes — build with: make            (server + client)
#                            make test       (unit tests + integration test)
CXX      ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra
CPPFLAGS += -Isrc -isystem third_party -DCPPHTTPLIB_OPENSSL_SUPPORT -DCPPHTTPLIB_TCP_NODELAY=true
LDLIBS   += -lssl -lcrypto -lpthread

BUILD := build
OBJ   := $(BUILD)/obj
TESTDIR := ../project_02_test

COMMON_SRC := src/common/crypto.cpp src/common/protocol.cpp src/common/jwt.cpp
SERVER_SRC := src/server/main.cpp src/server/store.cpp
CLIENT_SRC := src/client/main.cpp src/client/api.cpp

obj = $(patsubst src/%.cpp,$(OBJ)/%.o,$(1))
COMMON_OBJ := $(call obj,$(COMMON_SRC))
SERVER_OBJ := $(call obj,$(SERVER_SRC))
CLIENT_OBJ := $(call obj,$(CLIENT_SRC))
ALL_OBJ    := $(COMMON_OBJ) $(SERVER_OBJ) $(CLIENT_OBJ)

.PHONY: all test unit integration e2e clean certs
all: $(BUILD)/sn_server $(BUILD)/sn_client

$(BUILD)/sn_server: $(SERVER_OBJ) $(COMMON_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDLIBS)

$(BUILD)/sn_client: $(CLIENT_OBJ) $(COMMON_OBJ)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDLIBS)

$(BUILD)/test_crypto: $(TESTDIR)/test_crypto.cpp $(COMMON_OBJ)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $^ -o $@ $(LDLIBS)

$(OBJ)/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

unit: $(BUILD)/test_crypto
	./$(BUILD)/test_crypto

integration: all
	bash $(TESTDIR)/integration_test.sh $(abspath $(BUILD))

e2e: all
	bash $(TESTDIR)/e2e_test.sh $(abspath $(BUILD))

test: unit integration e2e

clean:
	rm -rf $(BUILD)

-include $(ALL_OBJ:.o=.d)

certs:
	bash scripts/gen_certs.sh ./certs
