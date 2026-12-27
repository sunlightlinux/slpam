/* SPDX-License-Identifier: Apache-2.0 */

/*
 * src/varlinkmsg.c: the io.systemd.Login messages the module sends, byte
 * for byte, and what it makes of the replies. Each rule the header states
 * has a case that breaks only that rule, so loosening it fails here.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "varlinkmsg.h"

static int failures, checks;

#define N(a) (sizeof(a) / sizeof((a)[0]))

#define EXPECT(cond, ...) do { \
        checks++; \
        if (!(cond)) { \
                printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                printf(__VA_ARGS__); \
                printf("\n"); \
                failures++; \
        } \
} while (0)

#define RELEASE_START "{\"method\":\"io.systemd.Login.ReleaseSession\",\"parameters\":{\"Id\":\""

/* The message without its NUL, which must be the last byte and counted. */
static void expect_message(char *msg, size_t len, const char *want, const char *what)
{
        EXPECT(msg != NULL, "%s: no message", what);
        if (msg == NULL)
                return;
        EXPECT(len == strlen(msg) + 1, "%s: length %zu does not count the NUL of %zu bytes", what, len,
               strlen(msg));
        EXPECT(strcmp(msg, want) == 0, "%s:\n  got  %s\n  want %s", what, msg, want);
        free(msg);
}

static void test_create_request(void)
{
        struct slpam_context c = {
                .service = "login", .type = "tty", .session_class = "user-early", .tty = "tty3",
                .seat = "seat0", .vtnr = 3,
        };
        struct slpam_varlink_pid pid = { .pid = 42, .pidfd_id = 7, .boot_id = "0123456789abcdef0123456789abcdef" };
        struct slpam_varlink_pid bare = { .pid = 42 };
        size_t len = 0;
        char *m;

        m = slpam_varlink_create_request(&c, 1000, &pid, NULL, &len);
        expect_message(m, len,
                       "{\"method\":\"io.systemd.Login.CreateSession\",\"parameters\":{\"UID\":1000,"
                       "\"PID\":{\"pid\":42,\"pidfdId\":7,\"bootId\":\"0123456789abcdef0123456789abcdef\"},"
                       "\"Service\":\"login\",\"Type\":\"tty\",\"Class\":\"user_early\",\"Seat\":\"seat0\","
                       "\"VTNr\":3,\"TTY\":\"tty3\",\"Remote\":false}}",
                       "a console login");

        /* No pidfd id: the pid alone. Empty strings and VT 0 are left out. */
        c = (struct slpam_context) { .service = "", .type = "x11", .session_class = "background-light",
                                     .desktop = "", .display = ":0", .remote = true, .remote_user = "bob",
                                     .remote_host = "far.example" };
        m = slpam_varlink_create_request(&c, 0, &bare, NULL, &len);
        expect_message(m, len,
                       "{\"method\":\"io.systemd.Login.CreateSession\",\"parameters\":{\"UID\":0,"
                       "\"PID\":{\"pid\":42},\"Type\":\"x11\",\"Class\":\"background_light\","
                       "\"Display\":\":0\",\"Remote\":true,\"RemoteUser\":\"bob\","
                       "\"RemoteHost\":\"far.example\"}}",
                       "a remote X login, by pid");

        /* ExtraDeviceAccess: split on ':', empty elements dropped, absent when nothing is left. */
        c = (struct slpam_context) { .type = "wayland", .session_class = "user" };
        m = slpam_varlink_create_request(&c, 1000, &bare, "render::web cam:", &len);
        expect_message(m, len,
                       "{\"method\":\"io.systemd.Login.CreateSession\",\"parameters\":{\"UID\":1000,"
                       "\"PID\":{\"pid\":42},\"Type\":\"wayland\",\"Class\":\"user\",\"Remote\":false,"
                       "\"ExtraDeviceAccess\":[\"render\",\"web cam\"]}}",
                       "extra devices");
        m = slpam_varlink_create_request(&c, 1000, &bare, ":::", &len);
        expect_message(m, len,
                       "{\"method\":\"io.systemd.Login.CreateSession\",\"parameters\":{\"UID\":1000,"
                       "\"PID\":{\"pid\":42},\"Type\":\"wayland\",\"Class\":\"user\",\"Remote\":false}}",
                       "an extra-device list of separators only");

        /* Escaping: a string that slipped past slpam_utf8 stays one string. */
        c = (struct slpam_context) { .type = "tty", .session_class = "user",
                                     .desktop = "a\"b\\c\n\x01\x1f\x7f\xc3\xa9" };
        m = slpam_varlink_create_request(&c, 1, &bare, NULL, &len);
        expect_message(m, len,
                       "{\"method\":\"io.systemd.Login.CreateSession\",\"parameters\":{\"UID\":1,"
                       "\"PID\":{\"pid\":42},\"Type\":\"tty\",\"Class\":\"user\","
                       "\"Desktop\":\"a\\\"b\\\\c\\u000a\\u0001\\u001f\\u007f\xc3\xa9\",\"Remote\":false}}",
                       "escaping");
}

/* A message is a string at every length its buffer grows at (test-san sees the byte after it). */
static void test_message_lengths(void)
{
        char id[1200];

        for (size_t n = 1; n < sizeof(id); n++) {
                size_t len = 0;
                char *m;

                memset(id, 'a', n);
                id[n] = '\0';
                m = slpam_varlink_release_request(id, &len);
                checks++;
                if (m == NULL || len != strlen(m) + 1 || len != strlen(RELEASE_START "\"}}") + n + 1) {
                        printf("FAIL %s:%d: an id of %zu bytes makes %zu\n", __FILE__, __LINE__, n, len);
                        failures++;
                }
                free(m);
        }
}

static void test_release_request(void)
{
        size_t len = 0;
        char *m = slpam_varlink_release_request("c7", &len);

        expect_message(m, len,
                       "{\"method\":\"io.systemd.Login.ReleaseSession\",\"parameters\":{\"Id\":\"c7\"}}",
                       "release");
}

static void test_boot_id(void)
{
        char out[33] = "unchanged";

        EXPECT(slpam_varlink_boot_id("0123ABCD-89ab-cdef-0123-456789abcdef\n", out) &&
               strcmp(out, "0123abcd89abcdef0123456789abcdef") == 0, "a boot id: %s", out);
        EXPECT(slpam_varlink_boot_id("0123abcd-89ab-cdef-0123-456789abcdef", out), "without the newline");
        strcpy(out, "unchanged");
        EXPECT(!slpam_varlink_boot_id("0123abcd89abcdef0123456789abcdef", out), "no dashes");
        EXPECT(!slpam_varlink_boot_id("0123abcd-89ab-cdef-0123-456789abcdeg", out), "not hex");
        EXPECT(!slpam_varlink_boot_id("0123abcd-89ab-cdef-0123-456789abcde", out), "short");
        EXPECT(!slpam_varlink_boot_id("0123abcd-89ab-cdef-0123-456789abcdef0", out), "long");
        EXPECT(!slpam_varlink_boot_id("0123abcd-89ab-cdef-0123-456789abcdef\n\n", out), "two newlines");
        EXPECT(!slpam_varlink_boot_id("", out), "empty");
        EXPECT(!slpam_varlink_boot_id("0123abcd-89ab-cdef-0123-456789abcdeG", out), "not hex, upper case");
        for (size_t i = 8; i <= 23; i += 5) {
                char id[] = "0123abcd-89ab-cdef-0123-456789abcdef";

                id[i] = '0';
                EXPECT(!slpam_varlink_boot_id(id, out), "a digit for the dash: %s", id);
        }
        EXPECT(strcmp(out, "unchanged") == 0, "a refused id changed out: %s", out);
}

static int parse(const char *s, bool session, struct slpam_varlink_reply *r)
{
        char err[128];

        return slpam_varlink_parse_reply(s, strlen(s), session, r, err, sizeof(err));
}

static void test_session_reply(void)
{
        struct slpam_varlink_reply r;

        EXPECT(parse("{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/run/user/1000\",\"UID\":1000,"
                     "\"Seat\":\"seat0\",\"VTNr\":3,\"Class\":\"user\",\"Type\":\"tty\",\"New\":1}}", true, &r) == 0,
               "a full reply");
        EXPECT(r.error == NULL && strcmp(r.id, "c3") == 0 && strcmp(r.runtime, "/run/user/1000") == 0 &&
               r.uid == 1000 && strcmp(r.seat, "seat0") == 0 && r.vtnr == 3, "the reply's fields");
        slpam_varlink_reply_clear(&r);

        EXPECT(parse("{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":0,\"Seat\":null,"
                     "\"VTNr\":null}}", true, &r) == 0 && r.seat == NULL && r.vtnr == 0, "null seat and VT");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":0,\"Seat\":\"\"}}", true,
                     &r) == 0 && r.seat == NULL, "an empty seat is none");
        slpam_varlink_reply_clear(&r);

        static const char *const bad[] = {
                "{\"parameters\":{\"RuntimePath\":\"/r\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"\",\"RuntimePath\":\"/r\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c-3\",\"RuntimePath\":\"/r\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c\\n\",\"RuntimePath\":\"/r\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"../c\",\"RuntimePath\":\"/r\",\"UID\":1}}",
                ("{\"parameters\":{\"Id\":\"c11111111111111111111111111111111111111111111111111111111111111111\","
                 "\"RuntimePath\":\"/r\",\"UID\":1}}"),
                "{\"parameters\":{\"Id\":3,\"RuntimePath\":\"/r\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"run/user\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\\n\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\\u001f\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\\u007f\",\"UID\":1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\"}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":-1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":4294967295}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":\"1000\"}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1.0}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1,\"Seat\":3}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1,\"Seat\":\"s\\t\"}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1,\"VTNr\":-1}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1,\"VTNr\":4294967296}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1,\"VTNr\":\"3\"}}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1},\"continues\":true}",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1},\"continues\":1}",
                "{\"parameters\":{\"Id\":\"c3\",\"Id\":\"c4\",\"RuntimePath\":\"/r\",\"UID\":1}}",
                "{\"parameters\":[]}",
                "{}",
                "[]",
                "\"c3\"",
                "not json",
                "{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1}} x",
        };
        for (size_t i = 0; i < N(bad); i++) {
                r.id = (char *) "untouched";
                EXPECT(parse(bad[i], true, &r) == -EINVAL, "accepted: %s", bad[i]);
                EXPECT(r.id == NULL && r.error == NULL, "a refused reply left fields set: %s", bad[i]);
                slpam_varlink_reply_clear(&r);
        }
        /* The id of the session such a reply made is kept, to release it. */
        EXPECT(parse("{\"parameters\":{\"Id\":\"c-3\",\"RuntimePath\":\"/r\",\"UID\":1}}", true, &r) == -EINVAL &&
               r.lost != NULL && strcmp(r.lost, "c-3") == 0, "the id is lost with a bad id");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"parameters\":{\"Id\":\"c3\"}}", true, &r) == -EINVAL &&
               r.lost != NULL && strcmp(r.lost, "c3") == 0, "the id is lost with a missing field");
        slpam_varlink_reply_clear(&r);
        /* With continues false, and an unknown member, it is still a reply. */
        EXPECT(parse("{\"parameters\":{\"Id\":\"c3\",\"RuntimePath\":\"/r\",\"UID\":1},\"continues\":false,"
                     "\"x\":{}}", true, &r) == 0, "continues false");
        slpam_varlink_reply_clear(&r);
}

static void test_errors(void)
{
        struct slpam_varlink_reply r;

        EXPECT(parse("{\"error\":\"io.systemd.Login.AlreadySessionMember\"}", true, &r) == 0 &&
               strcmp(r.error, SLPAM_VARLINK_ALREADY_MEMBER) == 0 && r.id == NULL && r.parameter == NULL,
               "an error without parameters");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"error\":\"org.varlink.service.InvalidParameter\",\"parameters\":{\"parameter\":\"Class\"}}",
                     true, &r) == 0 && strcmp(r.error, SLPAM_VARLINK_INVALID_PARAMETER) == 0 &&
               strcmp(r.parameter, "Class") == 0, "InvalidParameter names its parameter");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"error\":\"x.Y\",\"parameters\":{\"parameter\":7}}", true, &r) == 0 && r.parameter == NULL,
               "a parameter that is not a string is not one");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"error\":\"x.Y\",\"parameters\":{\"parameter\":\"Cl\\nass\"}}", true, &r) == 0 &&
               r.parameter == NULL, "nor one with a newline, which goes to the log");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"error\":\"x.Y\",\"parameters\":null}", false, &r) == 0, "null parameters");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"error\":\"\"}", true, &r) == -EINVAL, "an empty error name");
        EXPECT(parse("{\"error\":3}", true, &r) == -EINVAL, "an error that is not a string");
        EXPECT(parse("{\"error\":\"a\\nb\"}", true, &r) == -EINVAL, "an error with a newline");
        /* ReleaseSession's reply carries nothing. */
        EXPECT(parse("{}", false, &r) == 0 && r.error == NULL, "an empty reply to a release");
        slpam_varlink_reply_clear(&r);
        EXPECT(parse("{\"parameters\":{}}", false, &r) == 0 && r.error == NULL, "empty parameters");
        slpam_varlink_reply_clear(&r);
        /* Nothing is asked of it, but that it is a reply. */
        EXPECT(parse("[]", false, &r) == -EINVAL, "an array for a reply to a release");
        EXPECT(parse("{\"parameters\":[]}", false, &r) == -EINVAL, "an array for its parameters");
        EXPECT(parse("{\"continues\":true}", false, &r) == -EINVAL, "one that goes on");
}

static void test_size(void)
{
        struct slpam_varlink_reply r;
        size_t n = SLPAM_VARLINK_MAX_REPLY + 1;
        char *big = malloc(n);

        if (big == NULL)
                return;
        memset(big, ' ', n);
        big[0] = '{';
        big[n - 1] = '}';
        EXPECT(slpam_varlink_parse_reply(big, n, false, &r, NULL, 0) == -E2BIG, "a reply over the limit");
        EXPECT(slpam_varlink_parse_reply(big + 1, n - 1, false, &r, NULL, 0) == -EINVAL,
               "one at the limit is read (and is not JSON)");
        big[1] = '{';
        EXPECT(slpam_varlink_parse_reply(big + 1, n - 1, false, &r, NULL, 0) == 0, "one at the limit is read");
        slpam_varlink_reply_clear(&r);
        free(big);
}

static void test_session_id(void)
{
        EXPECT(slpam_varlink_session_id_ok("c1") && slpam_varlink_session_id_ok("42") &&
               slpam_varlink_session_id_ok("Ab9"), "valid ids");
        EXPECT(!slpam_varlink_session_id_ok(NULL) && !slpam_varlink_session_id_ok("") &&
               !slpam_varlink_session_id_ok("c_1") && !slpam_varlink_session_id_ok("c 1") &&
               !slpam_varlink_session_id_ok("\xc3\xa9") && !slpam_varlink_session_id_ok("self") &&
               !slpam_varlink_session_id_ok("auto"), "invalid ids");
        EXPECT(slpam_session_id_releasable("c-1") && slpam_session_id_releasable("selfie") &&
               !slpam_session_id_releasable("") && !slpam_session_id_releasable(NULL) &&
               !slpam_session_id_releasable("self") && !slpam_session_id_releasable("auto"), "ids to release");

        /* ASCII letters and digits, and no byte beside them; 64 of them, and 255 to release. */
        for (int c = 1; c < 256; c++) {
                char id[] = { 'c', (char) c, '\0' };
                bool want = strchr("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", c) != NULL;

                EXPECT(slpam_varlink_session_id_ok(id) == want, "byte %#x in an id", (unsigned) c);
        }
        for (size_t n = 63; n <= 257; n++) {
                char id[258];

                memset(id, 'c', n);
                id[n] = '\0';
                EXPECT(slpam_varlink_session_id_ok(id) == (n <= 64), "an id of %zu bytes", n);
                EXPECT(slpam_session_id_releasable(id) == (n <= 255), "an id of %zu bytes, to release", n);
        }
}

int main(void)
{
        test_create_request();
        test_release_request();
        test_message_lengths();
        test_boot_id();
        test_session_reply();
        test_errors();
        test_size();
        test_session_id();

        if (failures == 0)
                printf("ok: %d varlink checks\n", checks);
        else
                printf("%d of %d varlink checks failed\n", failures, checks);
        return failures != 0;
}
