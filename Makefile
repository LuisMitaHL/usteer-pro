CC ?= cc
CFLAGS ?= -std=gnu99 -O2 -g -Wall -Wextra -Werror
BUILD_DIR ?= /tmp/usteer-pro-tests

CORE_SOURCES = config_core.c policy_core.c event_ring.c

.PHONY: test parity clean

test: $(BUILD_DIR)/test_core $(BUILD_DIR)/dump_schema
	$(BUILD_DIR)/test_core
	python3 tests/parity_check.py $(BUILD_DIR)/dump_schema

parity: $(BUILD_DIR)/dump_schema
	python3 tests/parity_check.py $(BUILD_DIR)/dump_schema

$(BUILD_DIR)/test_core: tests/test_core.c $(CORE_SOURCES) config_core.h policy_core.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ tests/test_core.c $(CORE_SOURCES)

$(BUILD_DIR)/dump_schema: tests/dump_schema.c config_core.c config_core.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ tests/dump_schema.c config_core.c

clean:
	rm -rf $(BUILD_DIR)
