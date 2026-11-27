# slpam — pam_slinit.so
#
# Deliberately plain. A PAM module is one shared object with two exported
# symbols; a generator would be more machinery than the thing it builds.

CC      ?= cc
PKGCONF ?= pkg-config

CFLAGS  ?= -O2 -g -Wall -Wextra -Wformat=2 -Wshadow -Wstrict-prototypes \
           -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=2
# override: a packager passes CFLAGS and LDFLAGS on make's command line
# (xbps-src does), and a command-line variable silently discards a plain
# `+=`. These are not preferences to be replaced: without -fPIC and
# -shared there is no module, and without the version script and
# -fvisibility=hidden it exports whatever it likes.
override CFLAGS  += -fPIC -fvisibility=hidden
override CFLAGS  += $(shell $(PKGCONF) --cflags dbus-1)

# The system bus address is compiled in, from what dbus was built with,
# and never taken from the environment at run time: an address can name a
# program to run (src/pam_slinit.c, bus_open). Override it only to point a
# test build at a private bus.
SYSTEM_BUS_ADDRESS ?= $(shell $(PKGCONF) --variable=system_bus_default_address dbus-1)
ifeq ($(strip $(SYSTEM_BUS_ADDRESS)),)
SYSTEM_BUS_ADDRESS = unix:path=/run/dbus/system_bus_socket
endif
override CFLAGS  += -DSLPAM_SYSTEM_BUS_ADDRESS='"$(SYSTEM_BUS_ADDRESS)"'

# -z defs so an undefined symbol fails the link here rather than at
# dlopen time, inside sshd, on somebody's only route into the machine.
override LDFLAGS += -shared -Wl,-z,defs,-z,relro,-z,now
override LDFLAGS += -Wl,--version-script=src/pam_slinit.sym
# nodelete: libdbus keeps process-wide state (its message cache, its locks,
# the bus addresses) that only dbus_shutdown() frees, and that call is not
# ours to make inside somebody else's process. If pam_end() unloaded this
# module, libdbus would go with it and all of that would be lost each time,
# a few kilobytes per login in a daemon that does not fork for each one.
override LDFLAGS += -Wl,-z,nodelete
override LDLIBS  += $(shell $(PKGCONF) --libs dbus-1) -lpam

DESTDIR    ?=
PREFIX     ?= /usr
SECURITYDIR ?= $(PREFIX)/lib/security
BINDIR     ?= $(PREFIX)/bin
DOCDIR     ?= $(PREFIX)/share/doc/slpam
MAN8DIR    ?= $(PREFIX)/share/man/man8
MAN8        = man/pam_slinit.8 man/slpam-audit.8

MODULE = src/pam_slinit.so
AUDIT  = tools/slpam-audit
AUDIT_SRCS = tools/slpam-audit.c tools/pamconf.c tools/sshconf.c src/options.c src/caps.c
AUDIT_SAN  = tools/slpam-audit-san
# pam_slinit.c is the order of things; each other file is one concern.
# docs/ARCHITECTURE.md says which and why the line falls where it does.
SRCS   = src/pam_slinit.c src/pamutil.c src/options.c src/login1.c src/display.c \
         src/environment.c src/marker.c src/caps.c src/resources.c src/context.c src/osc.c src/area.c
HDRS   = src/pamutil.h src/options.h src/login1.h src/display.h src/environment.h \
         src/marker.h src/caps.h src/resources.h src/context.h src/osc.h src/area.h

all: $(MODULE) $(AUDIT)

# The Makefile too: a changed link flag must not leave the old object in place.
$(MODULE): $(SRCS) $(HDRS) src/pam_slinit.sym Makefile
	$(CC) $(CFLAGS) $(SRCS) -o $@ $(LDFLAGS) $(LDLIBS)

# slpam-audit: checks /etc/pam.d and sshd_config for what makes the module
# unsafe or ineffective. It shares the argument parser with the module, so
# an argument it calls unknown is one the module ignores.

# Its own link flags: the module's LDFLAGS make a shared object. A
# packager's LDFLAGS are not applied here, since `override` has already
# folded -shared and the version script into them.
$(AUDIT): $(AUDIT_SRCS) src/options.h src/caps.h tools/pamconf.h tools/sshconf.h Makefile
	$(CC) $(filter-out -fPIC -fvisibility=hidden,$(CFLAGS)) -fPIE $(AUDIT_SRCS) -o $@ \
		-pie -Wl,-z,relro,-z,now

audit: $(AUDIT)

# Fixture trees under tests/audit, each with the findings it must produce.
test-audit: $(AUDIT)
	tests/audit/run.sh $(AUDIT)

# The rules that decide what a session is registered as, without PAM or a
# bus: they are the part most easily got subtly wrong.
TEST = tests/test_context

# Only the files with neither PAM nor libdbus in them: what is tested here
# is the logic, not the plumbing, which `make e2e` covers.
TEST_SRCS = tests/test_context.c src/context.c src/osc.c src/area.c src/options.c src/caps.c src/resources.c

$(TEST): $(TEST_SRCS) $(HDRS)
	$(CC) -O0 -g -Wall -Wextra -Isrc $(TEST_SRCS) -o $@

test: $(TEST)
	./$(TEST)

# The same tests with the sanitizers watching: the area code makes and
# renames directories as root in a directory the user owns, and the OSC
# builder formats strings the user chose. Neither is where a stray byte
# should go unnoticed.
TEST_SAN = tests/test_context_san

$(TEST_SAN): $(TEST_SRCS) $(HDRS)
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer -Isrc $(TEST_SRCS) -o $@

test-san: $(TEST_SAN) $(AUDIT_SAN)
	./$(TEST_SAN)
	tests/audit/run.sh $(AUDIT_SAN)

# slpam-audit parses files an administrator wrote, with includes and
# continuation lines: the same sanitizers, over the same fixtures.
$(AUDIT_SAN): $(AUDIT_SRCS) src/options.h src/caps.h tools/pamconf.h tools/sshconf.h
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer $(AUDIT_SRCS) -o $@

# libFuzzer over every parser that takes a string from outside (options,
# capability lists, resource limits, the session description, OSC
# escaping), with ASan and UBSan, for FUZZ_SECONDS. Needs clang.
FUZZ = tests/fuzz/fuzz_parsers
FUZZ_SECONDS ?= 60
FUZZ_SRCS = tests/fuzz/fuzz_parsers.c src/options.c src/caps.c src/resources.c \
            src/context.c src/osc.c src/area.c tools/pamconf.c tools/sshconf.c

$(FUZZ): $(FUZZ_SRCS) $(HDRS) tools/pamconf.h tools/sshconf.h
	clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Isrc \
		$(FUZZ_SRCS) -o $@

fuzz: $(FUZZ)
	mkdir -p tests/fuzz/corpus
	./$(FUZZ) -max_total_time=$(FUZZ_SECONDS) -max_len=4096 tests/fuzz/corpus tests/fuzz/seeds

# The module inside a real PAM application, against a mock slinit-logind on
# a private bus. Needs dbus-daemon and python3 with dbus and gi; see
# tests/e2e/run.py for what it does and does not show.
PYTHON ?= python3

e2e:
	MAKE='$(MAKE)' CC='$(CC)' $(PYTHON) tests/e2e/run.py

# Logins through login(1) and sshd against slinit-logind, in a throwaway
# privileged Docker container (it rewrites /etc/pam.d there):
#   make integration LOGIND=/path/to/slinit-logind
integration:
	tests/integration/container.sh $(LOGIND)

# What the built object must be, checked rather than assumed. Each line is
# here because getting it wrong is silent:
#  - the exported symbols: with -fvisibility=hidden and no attribute the
#    module loads and PAM finds no entry point;
#  - NODELETE and BIND_NOW: a packager's LDFLAGS once replaced the
#    module's own, and nothing complained;
#  - the three libraries: the module exists so that libsystemd and
#    libelogind are not among them. musl's libc is libc.musl-<arch>.so.1.
check: $(MODULE)
	@got=$$(nm -D --defined-only $(MODULE) | awk '$$2=="T"{print $$3}' | sort | tr '\n' ' '); \
	want="pam_sm_close_session pam_sm_open_session "; \
	if [ "$$got" != "$$want" ]; then \
		echo "exported symbols are '$$got', want '$$want'" >&2; exit 1; \
	fi; \
	echo "exports exactly: $$got"
	@flags=$$(readelf -d $(MODULE) | awk '/FLAGS/{$$1=$$2=""; print}' | tr '\n' ' '); \
	for f in NODELETE NOW; do \
		case " $$flags " in *" $$f "*) ;; \
		*) echo "$(MODULE) is not linked $$f (flags:$$flags)" >&2; exit 1 ;; esac; \
	done; \
	echo "linked: NODELETE NOW"
	@got=$$(readelf -d $(MODULE) | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' \
		| sed -e 's/\.so.*//' -e 's/^libc\.musl-.*/libc/' | sort | tr '\n' ' '); \
	want="libc libdbus-1 libpam "; \
	if [ "$$got" != "$$want" ]; then \
		echo "needs '$$got', want '$$want'" >&2; exit 1; \
	fi; \
	echo "needs exactly: $$got"

install: $(MODULE) $(AUDIT)
	install -Dm755 $(MODULE) $(DESTDIR)$(SECURITYDIR)/pam_slinit.so
	install -Dm755 $(AUDIT) $(DESTDIR)$(BINDIR)/slpam-audit
	install -d $(DESTDIR)$(MAN8DIR)
	install -m644 $(MAN8) $(DESTDIR)$(MAN8DIR)/
	install -Dm644 NOTICE $(DESTDIR)$(DOCDIR)/NOTICE

# The manual pages, as mandoc reads them: a warning is an error, so that a
# page does not slowly drift into what only groff can make sense of.
lint-man:
	mandoc -Tlint -W warning $(MAN8)

clean:
	rm -f $(MODULE) $(AUDIT) $(AUDIT_SAN) $(TEST) $(TEST_SAN) $(FUZZ)
	rm -rf tests/fuzz/corpus
	rm -rf tests/e2e/_build

.PHONY: all audit check fuzz integration test test-san test-audit e2e install lint-man clean
