# slpam — pam_slinit.so
#
# Deliberately plain. A PAM module is one shared object with two exported
# symbols; a generator would be more machinery than the thing it builds.

CC      ?= cc
PKGCONF ?= pkg-config

CFLAGS  ?= -O2 -g -Wall -Wextra -Wformat=2 -Wshadow -Wstrict-prototypes \
           -fstack-protector-strong -fstack-clash-protection $(FORTIFY_DEFAULT)
# The default level, unless the caller's CPPFLAGS has a say (a level of its
# own, or -U): CFLAGS comes after CPPFLAGS and would redefine it.
FORTIFY_DEFAULT = $(if $(findstring _FORTIFY_SOURCE,$(CPPFLAGS)),,-D_FORTIFY_SOURCE=2)
# CFLAGS, CPPFLAGS, LDFLAGS and LDLIBS are the caller's and are never
# added to: make hands one that came from the environment on to the
# programs it runs, a make among them (the end-to-end tests run one), and
# that one would add to it again. What the build cannot do without is in
# the MODULE_ variables, which follow the caller's on each line: a packager
# passes CFLAGS and LDFLAGS on make's command line (xbps-src does), and
# without -fPIC and -shared there is no module, and without the version
# script and -fvisibility=hidden it exports whatever it likes.
MODULE_CFLAGS = -fPIC -fvisibility=hidden $(MODULE_DEFS)
# The headers and addresses the module's sources are compiled with, which
# slpam-audit needs too.
MODULE_DEFS = $(shell $(PKGCONF) --cflags dbus-1)

# The system bus address is compiled in, from what dbus was built with,
# and never taken from the environment at run time: an address can name a
# program to run (src/pam_slinit.c, bus_open). Override it only to point a
# test build at a private bus.
SYSTEM_BUS_ADDRESS ?= $(shell $(PKGCONF) --variable=system_bus_default_address dbus-1)
ifeq ($(strip $(SYSTEM_BUS_ADDRESS)),)
SYSTEM_BUS_ADDRESS = unix:path=/run/dbus/system_bus_socket
endif
MODULE_DEFS += -DSLPAM_SYSTEM_BUS_ADDRESS='"$(SYSTEM_BUS_ADDRESS)"'

# Where io.systemd.Login listens: the Varlink socket a session is
# registered through before D-Bus is tried (src/varlink.c). A path, compiled
# in and never read from the environment, like the bus address; only a test
# build points it elsewhere (tests/e2e).
VARLINK_LOGIN_ADDRESS ?= /run/systemd/io.systemd.Login
MODULE_DEFS += -DSLPAM_VARLINK_LOGIN_ADDRESS='"$(VARLINK_LOGIN_ADDRESS)"'

# Where the module looks for /etc/userdb and the other user-record
# directories, and /etc/machine-id: under this directory. Empty, the real
# ones; only a test build sets it (tests/e2e).
USERDB_ROOT ?=
MODULE_DEFS += -DSLPAM_USERDB_ROOT='"$(USERDB_ROOT)"'

# -z defs so an undefined symbol fails the link here rather than at
# dlopen time, inside sshd, on somebody's only route into the machine.
MODULE_LDFLAGS = -shared -Wl,-z,defs,-z,relro,-z,now
MODULE_LDFLAGS += -Wl,--version-script=src/pam_slinit.sym
# nodelete: libdbus keeps process-wide state (its message cache, its locks,
# the bus addresses) that only dbus_shutdown() frees, and that call is not
# ours to make inside somebody else's process. If pam_end() unloaded this
# module, libdbus would go with it and all of that would be lost each time,
# a few kilobytes per login in a daemon that does not fork for each one.
MODULE_LDFLAGS += -Wl,-z,nodelete
MODULE_LDLIBS = $(shell $(PKGCONF) --libs dbus-1) -lpam

DESTDIR    ?=
PREFIX     ?= /usr
SECURITYDIR ?= $(PREFIX)/lib/security
BINDIR     ?= $(PREFIX)/bin
DOCDIR     ?= $(PREFIX)/share/doc/slpam
MAN8DIR    ?= $(PREFIX)/share/man/man8
MAN8        = man/pam_slinit.8 man/slpam-audit.8

MODULE = src/pam_slinit.so
AUDIT  = tools/slpam-audit
AUDIT_SRCS = tools/slpam-audit.c tools/migrate.c tools/pamconf.c tools/pammod.c tools/pamstack.c tools/sshconf.c src/options.c src/caps.c src/context.c \
             src/json.c src/userrecord.c src/area.c
AUDIT_SAN  = tools/slpam-audit-san
# libslinit-login: sd-login, sd-daemon and the sd-journal writer for
# programs built against libelogind, answered from slinit-logind's records
# (docs/LIBSLINIT-LOGIN.md). Its own flags: the module's LDFLAGS carry the
# module's version script and -z nodelete, neither of which belongs here.
LIB_SONAME = libslinit-login.so.0
LIB        = lib/$(LIB_SONAME)
LIB_SRCS   = lib/util.c lib/login.c lib/daemon.c lib/journal.c
LIB_HDRS   = lib/internal.h include/systemd/sd-login.h include/systemd/sd-daemon.h \
             include/systemd/sd-journal.h
LIBDIR     ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
PKGCONFIGDIR ?= $(LIBDIR)/pkgconfig

# pam_slinit.c is the order of things; each other file is one concern.
# docs/ARCHITECTURE.md says which and why the line falls where it does.
SRCS   = src/pam_slinit.c src/pamutil.c src/options.c src/login1.c src/display.c \
         src/environment.c src/marker.c src/caps.c src/resources.c src/context.c src/osc.c src/area.c \
         src/json.c src/userrecord.c src/varlink.c src/varlinkmsg.c src/unixsock.c
HDRS   = src/pamutil.h src/options.h src/login1.h src/display.h src/environment.h \
         src/marker.h src/caps.h src/resources.h src/context.h src/osc.h src/area.h \
         src/json.h src/userrecord.h src/varlink.h src/varlinkmsg.h src/unixsock.h

all: $(MODULE) $(AUDIT) $(LIB)

# The Makefile too: a changed link flag must not leave the old object in place.
$(MODULE): $(SRCS) $(HDRS) src/pam_slinit.sym Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) $(MODULE_CFLAGS) $(SRCS) -o $@ $(LDFLAGS) $(MODULE_LDFLAGS) $(LDLIBS) $(MODULE_LDLIBS)

# slpam-audit: checks /etc/pam.d and sshd_config for what makes the module
# unsafe or ineffective. It shares the argument parser with the module, so
# an argument it calls unknown is one the module ignores.

# Its own link flags, MODULE_LDFLAGS make a shared object: the caller's
# LDFLAGS, then -pie and the -z flags, for the last one wins.
$(AUDIT): $(AUDIT_SRCS) $(HDRS) tools/migrate.h tools/pamconf.h tools/pammod.h tools/pamstack.h tools/sshconf.h Makefile
	$(CC) $(CPPFLAGS) $(filter-out -fPIC -fvisibility=hidden,$(CFLAGS)) $(MODULE_DEFS) -fPIE $(AUDIT_SRCS) -o $@ \
		$(LDFLAGS) -pie -Wl,-z,relro,-z,now

audit: $(AUDIT)

# -z defs as for the module; the version script names every symbol and
# the node libelogind 252 gives it, so a binary linked against libelogind
# resolves here unchanged.
$(LIB): $(LIB_SRCS) $(LIB_HDRS) lib/libslinit-login.sym Makefile
	$(CC) -Iinclude $(CPPFLAGS) $(filter-out -fvisibility=hidden,$(CFLAGS)) -fPIC -fvisibility=hidden \
		$(LIB_SRCS) -o $@ $(LDFLAGS) -shared -Wl,-soname,$(LIB_SONAME) \
		-Wl,--version-script=lib/libslinit-login.sym -Wl,-z,defs,-z,relro,-z,now

lib: $(LIB)

# The library's sources built straight into a test program, with sl_root a
# variable so the tests can give it a fixture tree.
TEST_LIB     = tests/lib/test_lib
TEST_LIB_SAN = tests/lib/test_lib_san

$(TEST_LIB): tests/lib/test_lib.c tests/lib/polkit.h $(LIB_SRCS) $(LIB_HDRS)
	$(CC) -O0 -g -Wall -Wextra -Wno-format-truncation -DSLLOGIN_TESTING -Iinclude -Ilib \
		tests/lib/test_lib.c $(LIB_SRCS) -o $@ -pthread

$(TEST_LIB_SAN): tests/lib/test_lib.c tests/lib/polkit.h $(LIB_SRCS) $(LIB_HDRS)
	$(CC) -O1 -g -Wall -Wextra -Wno-format-truncation -DSLLOGIN_TESTING -Iinclude -Ilib \
		-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
		tests/lib/test_lib.c $(LIB_SRCS) -o $@ -pthread

test-lib: $(TEST_LIB) $(TEST_LIB_SAN)
	./$(TEST_LIB)
	./$(TEST_LIB_SAN)

# What the built library must be: exactly the symbols, each at the node,
# the version script lists; nothing else global; its soname; libc and
# nothing else.
check-lib: $(LIB)
	@want=$$(mktemp) got=$$(mktemp); \
	awk '/^LIBSYSTEMD_[0-9]+ \{/{v=$$1} /^ +sd_[a-z0-9_]+;/{sub(/;/,"",$$1); print $$1"@"v}' \
		lib/libslinit-login.sym | sort > $$want; \
	readelf -W --dyn-syms $(LIB) | awk '$$7!="UND" && $$8 ~ /^sd_/ {sub(/@@/,"@",$$8); print $$8}' \
		| sort > $$got; \
	if ! cmp -s $$want $$got; then \
		echo "exported symbols differ from lib/libslinit-login.sym:" >&2; \
		diff $$want $$got >&2; rm -f $$want $$got; exit 1; \
	fi; \
	echo "exports exactly the $$(wc -l < $$want) symbols of lib/libslinit-login.sym"; \
	rm -f $$want $$got
	@other=$$(readelf -W --dyn-syms $(LIB) | awk '$$7!="UND" && $$5=="GLOBAL" && $$8 !~ /^sd_/ && $$8 !~ /^LIBSYSTEMD_/ {print $$8}'); \
	if [ -n "$$other" ]; then echo "exports more than sd_*: $$other" >&2; exit 1; fi
	@so=$$(readelf -d $(LIB) | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p'); \
	if [ "$$so" != "$(LIB_SONAME)" ]; then echo "soname is '$$so'" >&2; exit 1; fi; \
	echo "soname: $$so"
	@got=$$(readelf -d $(LIB) | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' \
		| sed -e 's/\.so.*//' -e 's/^libc\.musl-.*/libc/' | sort | tr '\n' ' '); \
	if [ "$$got" != "libc " ]; then echo "needs '$$got', want 'libc '" >&2; exit 1; fi; \
	echo "needs exactly: $$got"


# What the Makefile does with a caller's flags (tests/build/flags.sh).
test-build:
	MAKE='$(MAKE)' CC='$(CC)' tests/build/flags.sh

# Fixture trees under tests/audit, each with the findings it must produce.
test-audit: $(AUDIT)
	tests/audit/run.sh $(AUDIT)
	tests/audit/migrate-apply.sh $(AUDIT)
	tests/audit/userdb-perms.sh $(AUDIT)
	tests/audit/unreadable.sh $(AUDIT)
	tests/audit/renames.sh $(AUDIT)
	tests/audit/containment.sh $(AUDIT)
	tests/audit/libpam.sh $(AUDIT)
	tests/audit/output.sh $(AUDIT)
	@if command -v python3 >/dev/null; then echo tests/audit/bounds.py $(AUDIT); tests/audit/bounds.py $(AUDIT); \
		else echo "skip: no python3 for bounds.py"; fi
	tests/audit/migrate-no-module.sh $(AUDIT)
	tests/audit/json.sh $(AUDIT)

# The rules that decide what a session is registered as, without PAM or a
# bus: they are the part most easily got subtly wrong.
TEST = tests/test_context

# Only the files with neither PAM nor libdbus in them: what is tested here
# is the logic, not the plumbing, which `make e2e` covers.
TEST_SRCS = tests/test_context.c src/context.c src/osc.c src/area.c src/options.c src/caps.c src/resources.c tools/migrate.c tools/pamconf.c \
            src/json.c src/userrecord.c

$(TEST): $(TEST_SRCS) $(HDRS) tools/migrate.h tools/pamconf.h
	$(CC) -O0 -g -Wall -Wextra -DSLPAM_USERDB_ROOT='"."' -Isrc $(TEST_SRCS) -o $@

# The JSON reader for user records, on its own: it shares nothing with the
# files above. Not in the module's SRCS until something there reads a record.
TEST_JSON      = tests/test_json
TEST_JSON_SAN  = tests/test_json_san
TEST_JSON_SRCS = tests/test_json.c src/json.c

$(TEST_JSON): $(TEST_JSON_SRCS) src/json.h
	$(CC) -O0 -g -Wall -Wextra -Isrc $(TEST_JSON_SRCS) -o $@

$(TEST_JSON_SAN): $(TEST_JSON_SRCS) src/json.h
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer -Isrc $(TEST_JSON_SRCS) -o $@

# io.systemd.Login's messages, built and read without a socket: what the
# module sends over Varlink and what it accepts back.
TEST_VARLINK      = tests/test_varlink
TEST_VARLINK_SAN  = tests/test_varlink_san
TEST_VARLINK_SRCS = tests/test_varlink.c src/varlinkmsg.c src/json.c

$(TEST_VARLINK): $(TEST_VARLINK_SRCS) src/varlinkmsg.h src/json.h src/context.h
	$(CC) -O0 -g -Wall -Wextra -Isrc $(TEST_VARLINK_SRCS) -o $@

$(TEST_VARLINK_SAN): $(TEST_VARLINK_SRCS) src/varlinkmsg.h src/json.h src/context.h
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer -Isrc $(TEST_VARLINK_SRCS) -o $@

# The module's own sockets, with the Varlink client over one of them, against
# the running kernel. The path is relative: the test makes a directory of its
# own and goes there. TEST_UNIXSOCK_LDFLAGS=-static builds one to copy to a
# machine with another kernel.
TEST_UNIXSOCK      = tests/test_unixsock
TEST_UNIXSOCK_SAN  = tests/test_unixsock_san
TEST_UNIXSOCK_SRCS = tests/test_unixsock.c src/unixsock.c src/varlink.c src/varlinkmsg.c src/json.c src/context.c
TEST_UNIXSOCK_DEFS = -DSLPAM_VARLINK_LOGIN_ADDRESS='"io.systemd.Login"' $(shell $(PKGCONF) --cflags dbus-1)
TEST_UNIXSOCK_LDFLAGS ?=

$(TEST_UNIXSOCK): $(TEST_UNIXSOCK_SRCS) $(HDRS)
	$(CC) -O0 -g -Wall -Wextra $(TEST_UNIXSOCK_DEFS) -Isrc $(TEST_UNIXSOCK_SRCS) -o $@ $(TEST_UNIXSOCK_LDFLAGS)

$(TEST_UNIXSOCK_SAN): $(TEST_UNIXSOCK_SRCS) $(HDRS)
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer $(TEST_UNIXSOCK_DEFS) -Isrc $(TEST_UNIXSOCK_SRCS) -o $@

test: $(TEST) $(TEST_JSON) $(TEST_VARLINK) $(TEST_UNIXSOCK)
	./$(TEST)
	./$(TEST_JSON)
	./$(TEST_VARLINK)
	./$(TEST_UNIXSOCK)

# The same tests with the sanitizers watching: the area code makes and
# renames directories as root in a directory the user owns, and the OSC
# builder formats strings the user chose. Neither is where a stray byte
# should go unnoticed.
TEST_SAN = tests/test_context_san

$(TEST_SAN): $(TEST_SRCS) $(HDRS) tools/migrate.h tools/pamconf.h
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer -DSLPAM_USERDB_ROOT='"."' -Isrc $(TEST_SRCS) -o $@

test-san: $(TEST_SAN) $(TEST_JSON_SAN) $(TEST_VARLINK_SAN) $(TEST_UNIXSOCK_SAN) $(AUDIT_SAN)
	./$(TEST_SAN)
	./$(TEST_JSON_SAN)
	./$(TEST_VARLINK_SAN)
	./$(TEST_UNIXSOCK_SAN)
	tests/audit/run.sh $(AUDIT_SAN)
	tests/audit/migrate-apply.sh $(AUDIT_SAN)
	tests/audit/userdb-perms.sh $(AUDIT_SAN)
	tests/audit/unreadable.sh $(AUDIT_SAN)
	tests/audit/renames.sh $(AUDIT_SAN)
	tests/audit/containment.sh $(AUDIT_SAN)
	tests/audit/libpam.sh $(AUDIT_SAN)
	tests/audit/output.sh $(AUDIT_SAN)
	@if command -v python3 >/dev/null; then echo tests/audit/bounds.py $(AUDIT_SAN); tests/audit/bounds.py $(AUDIT_SAN); \
		else echo "skip: no python3 for bounds.py"; fi
	tests/audit/migrate-no-module.sh $(AUDIT_SAN)
	tests/audit/json.sh $(AUDIT_SAN)

# slpam-audit parses files an administrator wrote, with includes and
# continuation lines: the same sanitizers, over the same fixtures.
$(AUDIT_SAN): $(AUDIT_SRCS) $(HDRS) tools/migrate.h tools/pamconf.h tools/pammod.h tools/pamstack.h tools/sshconf.h
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
		-fno-omit-frame-pointer $(AUDIT_SRCS) -o $@

# libFuzzer over every parser that takes a string from outside (options,
# capability lists, resource limits, the session description, OSC
# escaping, JSON), with ASan and UBSan, for FUZZ_SECONDS. Needs clang.
FUZZ = tests/fuzz/fuzz_parsers
FUZZ_SECONDS ?= 60
FUZZ_SRCS = tests/fuzz/fuzz_parsers.c src/options.c src/caps.c src/resources.c \
            src/context.c src/osc.c src/area.c src/json.c src/userrecord.c src/varlinkmsg.c tools/migrate.c tools/pamconf.c \
            tools/pammod.c tools/pamstack.c tools/sshconf.c

$(FUZZ): $(FUZZ_SRCS) $(HDRS) tools/migrate.h tools/pamconf.h tools/pammod.h tools/pamstack.h tools/sshconf.h
	clang -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Isrc \
		$(FUZZ_SRCS) -o $@

fuzz: $(FUZZ)
	mkdir -p tests/fuzz/corpus
	./$(FUZZ) -max_total_time=$(FUZZ_SECONDS) -max_len=4096 tests/fuzz/corpus tests/fuzz/seeds

# The same parsers and checks without libFuzzer: gcc, and inputs that depend
# on FUZZ_SEED alone (tests/fuzz/standalone.c).
FUZZ_GCC   = tests/fuzz/fuzz_standalone
FUZZ_RUNS ?= 300000
FUZZ_SEED ?= 1

$(FUZZ_GCC): tests/fuzz/standalone.c $(FUZZ_SRCS) $(HDRS) tools/migrate.h tools/pamconf.h tools/pammod.h tools/pamstack.h tools/sshconf.h
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
		-Isrc tests/fuzz/standalone.c $(FUZZ_SRCS) -o $@

fuzz-gcc: $(FUZZ_GCC)
	./$(FUZZ_GCC) tests/fuzz/seeds $(FUZZ_RUNS) $(FUZZ_SEED)

# The module inside a real PAM application, against a mock slinit-logind on
# a private bus. Needs dbus-daemon and python3 with dbus and gi; see
# tests/e2e/run.py for what it does and does not show.
PYTHON ?= python3

e2e:
	MAKE='$(MAKE)' CC='$(CC)' $(PYTHON) tests/e2e/run.py

# The same cases with the memory of the login process watched: the module,
# pamapp and setdata.so built with ASan and UBSan, or as they are and under
# valgrind, which also sees inside libdbus and libpam and finds the file
# descriptors left open. gcc's runtime, not clang's: the module is linked
# with -z defs, and clang leaves a shared object's to the executable.
e2e-san:
	SLPAM_E2E_CHECK=asan MAKE='$(MAKE)' CC='$(CC)' $(PYTHON) tests/e2e/run.py

e2e-valgrind:
	SLPAM_E2E_CHECK=valgrind MAKE='$(MAKE)' CC='$(CC)' $(PYTHON) tests/e2e/run.py

# Each call of the module's that can fail for want of memory or of a file
# descriptor, failed in turn, on each way through it, under ASan and UBSan
# (tests/e2e/faults.c). Not part of e2e.
e2e-faults:
	SLPAM_E2E_FAULTS=1 SLPAM_E2E_CHECK=asan MAKE='$(MAKE)' CC='$(CC)' $(PYTHON) tests/e2e/run.py Faults

# What the module costs a login, in microseconds: not a test, and not part
# of any. BENCH_N, BENCH_RUNS, BENCH_ONLY and BENCH_AGAINST are read from the
# environment; tests/bench/run.py describes them.
bench:
	MAKE='$(MAKE)' CC='$(CC)' PKGCONF='$(PKGCONF)' $(PYTHON) tests/bench/run.py

# Thousands of logins against a real slinit-logind, and what is left of them
# afterwards: descriptors, memory, records, cgroups. Not part of any other
# target, and skipped without a daemon. As root in a throwaway privileged
# container (docs/TESTING.md); tests/soak/run.py describes its variables.
#   make soak LOGIND=/path/to/slinit-logind
soak:
	SLPAM_E2E_LOGIND='$(or $(LOGIND),$(SLPAM_E2E_LOGIND))' MAKE='$(MAKE)' CC='$(CC)' \
		$(PYTHON) tests/soak/run.py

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
#  - slpam-audit's hardening: a caller's LDFLAGS=-no-pie once undid its
#    position independence;
#  - the three libraries: the module exists so that libsystemd and
#    libelogind are not among them. musl's libc is libc.musl-<arch>.so.1.
check: $(MODULE) $(AUDIT)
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
	@type=$$(readelf -h $(AUDIT) | awk '$$1=="Type:"{print $$2}'); \
	if [ "$$type" != DYN ]; then \
		echo "$(AUDIT) is not position independent (ELF type $$type)" >&2; exit 1; \
	fi; \
	flags=$$(readelf -d $(AUDIT) | awk '/FLAGS/{$$1=$$2=""; print}' | tr '\n' ' '); \
	case " $$flags " in *" NOW "*) ;; \
		*) echo "$(AUDIT) is not linked NOW (flags:$$flags)" >&2; exit 1 ;; esac; \
	if ! readelf -lW $(AUDIT) | grep -q GNU_RELRO; then \
		echo "$(AUDIT) has no RELRO segment" >&2; exit 1; \
	fi; \
	echo "$(AUDIT): PIE RELRO NOW"

install: $(MODULE) $(AUDIT) $(LIB)
	install -Dm755 $(MODULE) $(DESTDIR)$(SECURITYDIR)/pam_slinit.so
	install -Dm755 $(AUDIT) $(DESTDIR)$(BINDIR)/slpam-audit
	install -d $(DESTDIR)$(MAN8DIR)
	install -m644 $(MAN8) $(DESTDIR)$(MAN8DIR)/
	install -Dm644 NOTICE $(DESTDIR)$(DOCDIR)/NOTICE
	install -Dm755 $(LIB) $(DESTDIR)$(LIBDIR)/$(LIB_SONAME)
	ln -sf $(LIB_SONAME) $(DESTDIR)$(LIBDIR)/libslinit-login.so
	install -d $(DESTDIR)$(INCLUDEDIR)/slinit-login/systemd
	install -m644 include/systemd/sd-login.h include/systemd/sd-daemon.h \
		include/systemd/sd-journal.h $(DESTDIR)$(INCLUDEDIR)/slinit-login/systemd/
	install -d $(DESTDIR)$(PKGCONFIGDIR)
	sed -e 's|@PREFIX@|$(PREFIX)|' -e 's|@LIBDIR@|$(LIBDIR)|' -e 's|@INCLUDEDIR@|$(INCLUDEDIR)|' \
		lib/libslinit-login.pc.in > $(DESTDIR)$(PKGCONFIGDIR)/libslinit-login.pc
	chmod 644 $(DESTDIR)$(PKGCONFIGDIR)/libslinit-login.pc

# Programs linked against libelogind find this library under its name.
# Not part of `install`: the link replaces a file libelogind's package owns.
install-elogind-compat:
	install -d $(DESTDIR)$(LIBDIR)
	ln -sf $(LIB_SONAME) $(DESTDIR)$(LIBDIR)/libelogind.so.0

# The manual pages, as mandoc reads them: a warning is an error, so that a
# page does not slowly drift into what only groff can make sense of.
lint-man:
	mandoc -Tlint -W warning $(MAN8)

clean:
	rm -f $(MODULE) $(AUDIT) $(AUDIT_SAN) $(TEST) $(TEST_SAN) $(TEST_JSON) $(TEST_JSON_SAN) $(FUZZ) $(FUZZ_GCC)
	rm -f $(TEST_VARLINK) $(TEST_VARLINK_SAN) $(TEST_UNIXSOCK) $(TEST_UNIXSOCK_SAN)
	rm -f $(LIB) $(TEST_LIB) $(TEST_LIB_SAN)
	rm -rf tests/fuzz/corpus
	rm -rf tests/e2e/_build tests/e2e/__pycache__

.PHONY: all audit check check-lib lib test-lib test-build install-elogind-compat fuzz fuzz-gcc integration test test-san test-audit e2e e2e-san e2e-valgrind e2e-faults soak bench install lint-man clean
