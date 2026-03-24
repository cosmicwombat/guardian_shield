CC     = gcc
CFLAGS = -Wall -Wextra -std=c11 -I. -I..

all: test_parser test_scorer test_mac_tracker test_baseline test_adv_parser
	./test_parser
	./test_scorer
	./test_mac_tracker
	./test_baseline
	./test_adv_parser

# -I. must come before -I.. so tests/guardian_shield.h shadows the real one
test_parser: test_parser.c ../uart/marauder_parser.c
	$(CC) $(CFLAGS) -o $@ test_parser.c ../uart/marauder_parser.c

test_scorer: test_scorer.c ../engine/threat_scorer.c ../engine/mac_tracker.c ../engine/baseline.c
	$(CC) $(CFLAGS) -o $@ test_scorer.c ../engine/threat_scorer.c ../engine/mac_tracker.c ../engine/baseline.c

test_mac_tracker: test_mac_tracker.c ../engine/mac_tracker.c
	$(CC) $(CFLAGS) -o $@ test_mac_tracker.c ../engine/mac_tracker.c

test_baseline: test_baseline.c ../engine/baseline.c
	$(CC) $(CFLAGS) -o $@ test_baseline.c

test_adv_parser: test_adv_parser.c ../ble/adv_parser.c
	$(CC) $(CFLAGS) -o $@ test_adv_parser.c

clean:
	rm -f test_parser test_scorer test_mac_tracker test_baseline test_adv_parser

.PHONY: all clean
