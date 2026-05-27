/*
 * IE2102 - Network Programming Assignment
 * Secure Multiprocessor TCP Application Server
 * Registration No: IT24103965
 * SID: 2410
 * Port: 50965
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ─── Configuration ─────────────────────────────────────── */
#define PORT            50965
#define SID             "2410"
#define REGNO           "IT24103965"
#define MAX_PAYLOAD     4096
#define MAX_USERS       256
#define TOKEN_EXPIRY    300          /* 5 minutes in seconds */
#define MAX_LOGIN_TRIES 5
#define LOCKOUT_TIME    300          /* 5 minutes lockout   */
#define RATE_LIMIT_MAX  20           /* max requests per window */
#define RATE_WINDOW     60           /* 60-second window */
#define LOG_FILE        "server_IT24103965.log"
#define DATA_DIR        "/srv/ie2102/IT24103965"
#define USER_FILE       "/srv/ie2102/IT24103965/users.db"

/* ─── Simple salted hash (SHA-256 not available without OpenSSL,
       so we use a deterministic mixing hash good enough for the
       assignment; swap with SHA-256 if OpenSSL is available) ── */
static unsigned long djb2(const char *str) {
    unsigned long hash = 5381;
    int c;
    while ((c = (unsigned char)*str++))
        hash = ((hash << 5) + hash) ^ c;
    return hash;
}

/* produce a hex string: hash(salt + password) */
static void make_hash(const char *salt, const char *pass, char *out, size_t outlen) {
    char combined[512];
    snprintf(combined, sizeof(combined), "%s$%s$IE2102SECRET", salt, pass);
    unsigned long h1 = djb2(combined);
    /* second pass for more mixing */
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%lu%s", h1, salt);
    unsigned long h2 = djb2(tmp);
    snprintf(out, outlen, "%016lx%016lx", h1, h2);
}

/* ─── Data structures ───────────────────────────────────── */
typedef struct {
    char username[64];
    char salt[32];
    char hashed_pass[64];
    int  locked;
    int  fail_count;
    time_t lock_time;
} User;

typedef struct {
    char     token[64];
    char     username[64];
    time_t   last_active;
    int      valid;
} Session;

/* ─── Globals (only used in child processes after fork) ─── */
static Session g_session = {0};   /* one session per child */

/* ─── Rate limiting (per child / connection) ────────────── */
static int    g_req_count  = 0;
static time_t g_rate_start = 0;

/* ─── Logging ───────────────────────────────────────────── */
static void log_event(const char *client_ip, int client_port,
                      pid_t pid, const char *username,
                      const char *command, const char *result)
{
    FILE *f = fopen(LOG_FILE, "a");
    if (!f) return;

    time_t now = time(NULL);
    char tbuf[32];
    struct tm *tm_info = localtime(&now);
    strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", tm_info);

    fprintf(f, "[%s] IP=%s:%d PID=%d USER=%s CMD=%s RESULT=%s\n",
            tbuf, client_ip, client_port, (int)pid,
            username ? username : "-",
            command  ? command  : "-",
            result   ? result   : "-");
    fclose(f);
}

/* ─── Directory / file helpers ──────────────────────────── */
static void ensure_dirs(void) {
    mkdir("/srv",                    0755);
    mkdir("/srv/ie2102",             0755);
    mkdir(DATA_DIR,                  0755);
}

/* ─── User DB helpers ───────────────────────────────────── */
/* Lock-free flat-file DB. Each line:
   username:salt:hash:locked:fail_count:lock_time  */

static int load_users(User *users, int *count) {
    *count = 0;
    FILE *f = fopen(USER_FILE, "r");
    if (!f) return 0;
    char line[256];
    while (fgets(line, sizeof(line), f) && *count < MAX_USERS) {
        line[strcspn(line, "\n")] = 0;
        User *u = &users[*count];
        if (sscanf(line, "%63[^:]:%31[^:]:%63[^:]:%d:%d:%ld",
                   u->username, u->salt, u->hashed_pass,
                   &u->locked, &u->fail_count, &u->lock_time) == 6)
            (*count)++;
    }
    fclose(f);
    return 1;
}

static int save_users(User *users, int count) {
    FILE *f = fopen(USER_FILE, "w");
    if (!f) return 0;
    for (int i = 0; i < count; i++) {
        fprintf(f, "%s:%s:%s:%d:%d:%ld\n",
                users[i].username, users[i].salt, users[i].hashed_pass,
                users[i].locked, users[i].fail_count, (long)users[i].lock_time);
    }
    fclose(f);
    return 1;
}

static User *find_user(User *users, int count, const char *uname) {
    for (int i = 0; i < count; i++)
        if (strcmp(users[i].username, uname) == 0)
            return &users[i];
    return NULL;
}

/* ─── Token generator ───────────────────────────────────── */
static void gen_token(const char *username, char *out, size_t outlen) {
    char buf[128];
    snprintf(buf, sizeof(buf), "%s%ld%d", username, (long)time(NULL), rand());
    unsigned long h = djb2(buf);
    snprintf(out, outlen, "TOK%lu%s", h, SID);
}

/* ─── Username validation ───────────────────────────────── */
static int valid_username(const char *u) {
    if (strlen(u) < 3 || strlen(u) > 32) return 0;
    for (const char *p = u; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '_') return 0;
    return 1;
}

/* ─── Send helpers ──────────────────────────────────────── */
static void send_ok(int fd, const char *code, const char *msg) {
    char buf[512];
    snprintf(buf, sizeof(buf), "OK %s SID:%s %s\n", code, SID, msg);
    send(fd, buf, strlen(buf), 0);
}

static void send_err(int fd, const char *code, const char *msg) {
    char buf[512];
    snprintf(buf, sizeof(buf), "ERR %s SID:%s %s\n", code, SID, msg);
    send(fd, buf, strlen(buf), 0);
}

/* ─── Reliable recv_n: read exactly n bytes ─────────────── */
static int recv_n(int fd, char *buf, int n) {
    int total = 0;
    while (total < n) {
        int r = recv(fd, buf + total, n - total, 0);
        if (r <= 0) return r;
        total += r;
    }
    return total;
}

/* ─── Read one framed message: LEN:<n>\n<payload> ───────── */
/* Returns payload length on success, -1 on error, 0 on disconnect */
static int read_framed(int fd, char *payload, int payload_max) {
    /* Read header line until '\n' */
    char hdr[64];
    int  hi = 0;
    while (hi < (int)sizeof(hdr) - 1) {
        char c;
        int r = recv(fd, &c, 1, 0);
        if (r <= 0) return r;
        if (c == '\n') break;
        hdr[hi++] = c;
    }
    hdr[hi] = 0;

    /* Parse LEN:<n> */
    if (strncmp(hdr, "LEN:", 4) != 0) return -1;
    int n = atoi(hdr + 4);
    if (n <= 0)             return -1;   /* invalid length */
    if (n > MAX_PAYLOAD)    return -2;   /* oversized */
    if (n > payload_max -1) return -2;

    /* Read exactly n bytes */
    int r = recv_n(fd, payload, n);
    if (r <= 0) return r;
    payload[n] = 0;
    return n;
}

/* ─── Command processor ─────────────────────────────────── */
static void handle_register(int fd, char *args,
                             const char *ip, int port, pid_t pid) {
    char uname[64], pass[128];
    if (sscanf(args, "%63s %127s", uname, pass) != 2) {
        send_err(fd, "400", "Usage: REGISTER <user> <pass>");
        log_event(ip, port, pid, NULL, "REGISTER", "ERR bad args");
        return;
    }
    if (!valid_username(uname)) {
        send_err(fd, "400", "Invalid username (3-32 alnum/_)");
        log_event(ip, port, pid, uname, "REGISTER", "ERR invalid username");
        return;
    }

    User users[MAX_USERS]; int count;
    load_users(users, &count);

    if (find_user(users, count, uname)) {
        send_err(fd, "409", "Username already exists");
        log_event(ip, port, pid, uname, "REGISTER", "ERR duplicate");
        return;
    }
    if (count >= MAX_USERS) {
        send_err(fd, "503", "Server full");
        return;
    }

    User *u = &users[count++];
    strncpy(u->username, uname, sizeof(u->username)-1);
    /* generate salt */
    snprintf(u->salt, sizeof(u->salt), "%lx%d", (unsigned long)time(NULL), rand());
    make_hash(u->salt, pass, u->hashed_pass, sizeof(u->hashed_pass));
    u->locked = 0; u->fail_count = 0; u->lock_time = 0;

    /* create user data directory */
    char udir[256];
    snprintf(udir, sizeof(udir), "%s/%s", DATA_DIR, uname);
    mkdir(udir, 0755);

    save_users(users, count);
    send_ok(fd, "201", "User registered successfully");
    log_event(ip, port, pid, uname, "REGISTER", "OK");
}

static void handle_login(int fd, char *args,
                          const char *ip, int port, pid_t pid) {
    char uname[64], pass[128];
    if (sscanf(args, "%63s %127s", uname, pass) != 2) {
        send_err(fd, "400", "Usage: LOGIN <user> <pass>");
        return;
    }

    User users[MAX_USERS]; int count;
    load_users(users, &count);
    User *u = find_user(users, count, uname);
    if (!u) {
        send_err(fd, "401", "Invalid credentials");
        log_event(ip, port, pid, uname, "LOGIN", "ERR no user");
        return;
    }

    /* Check lockout */
    if (u->locked) {
        if (time(NULL) - u->lock_time < LOCKOUT_TIME) {
            send_err(fd, "403", "Account locked due to too many failed attempts");
            log_event(ip, port, pid, uname, "LOGIN", "ERR locked");
            return;
        }
        /* lockout expired */
        u->locked = 0; u->fail_count = 0;
    }

    /* Verify password */
    char computed[64];
    make_hash(u->salt, pass, computed, sizeof(computed));
    if (strcmp(computed, u->hashed_pass) != 0) {
        u->fail_count++;
        if (u->fail_count >= MAX_LOGIN_TRIES) {
            u->locked    = 1;
            u->lock_time = time(NULL);
            save_users(users, count);
            send_err(fd, "403", "Too many failed attempts. Account locked for 5 minutes.");
            log_event(ip, port, pid, uname, "LOGIN", "ERR locked after brute force");
        } else {
            save_users(users, count);
            char msg[64];
            snprintf(msg, sizeof(msg), "Invalid credentials (%d/%d)",
                     u->fail_count, MAX_LOGIN_TRIES);
            send_err(fd, "401", msg);
            log_event(ip, port, pid, uname, "LOGIN", "ERR wrong pass");
        }
        return;
    }

    /* Success */
    u->fail_count = 0; u->locked = 0;
    save_users(users, count);

    /* Issue session token */
    gen_token(uname, g_session.token, sizeof(g_session.token));
    strncpy(g_session.username, uname, sizeof(g_session.username)-1);
    g_session.last_active = time(NULL);
    g_session.valid = 1;

    char msg[128];
    snprintf(msg, sizeof(msg), "Login successful. TOKEN:%s", g_session.token);
    send_ok(fd, "200", msg);
    log_event(ip, port, pid, uname, "LOGIN", "OK");
}

static void handle_logout(int fd, const char *ip, int port, pid_t pid) {
    if (!g_session.valid) {
        send_err(fd, "401", "Not logged in");
        return;
    }
    char uname[64];
    strncpy(uname, g_session.username, sizeof(uname)-1);
    memset(&g_session, 0, sizeof(g_session));
    send_ok(fd, "200", "Logged out successfully");
    log_event(ip, port, pid, uname, "LOGOUT", "OK");
}

/* Check token validity; return 1 if valid */
static int check_session(int fd) {
    if (!g_session.valid) {
        send_err(fd, "401", "Authentication required. Please LOGIN first.");
        return 0;
    }
    if (time(NULL) - g_session.last_active > TOKEN_EXPIRY) {
        memset(&g_session, 0, sizeof(g_session));
        send_err(fd, "401", "Session expired. Please LOGIN again.");
        return 0;
    }
    g_session.last_active = time(NULL);
    return 1;
}

static void handle_whoami(int fd, const char *ip, int port, pid_t pid) {
    if (!check_session(fd)) return;
    char msg[128];
    snprintf(msg, sizeof(msg), "You are logged in as: %s", g_session.username);
    send_ok(fd, "200", msg);
    log_event(ip, port, pid, g_session.username, "WHOAMI", "OK");
}

static void handle_echo(int fd, char *args,
                         const char *ip, int port, pid_t pid) {
    if (!check_session(fd)) return;
    send_ok(fd, "200", args);
    log_event(ip, port, pid, g_session.username, "ECHO", "OK");
}

static void handle_time(int fd, const char *ip, int port, pid_t pid) {
    if (!check_session(fd)) return;
    time_t now = time(NULL);
    char msg[64];
    strncpy(msg, ctime(&now), sizeof(msg)-1);
    msg[strcspn(msg, "\n")] = 0;
    send_ok(fd, "200", msg);
    log_event(ip, port, pid, g_session.username, "TIME", "OK");
}

static void handle_store(int fd, char *args,
                          const char *ip, int port, pid_t pid) {
    if (!check_session(fd)) return;
    /* STORE <filename> <data> */
    char fname[64], data[4096];
    if (sscanf(args, "%63s %4095[^\n]", fname, data) < 1) {
        send_err(fd, "400", "Usage: STORE <filename> [data]");
        return;
    }
    char path[256];
    snprintf(path, sizeof(path), "%s/%s/%s", DATA_DIR, g_session.username, fname);
    FILE *f = fopen(path, "w");
    if (!f) {
        send_err(fd, "500", "Could not store file");
        log_event(ip, port, pid, g_session.username, "STORE", "ERR fopen");
        return;
    }
    fprintf(f, "%s\n", data);
    fclose(f);
    send_ok(fd, "200", "File stored successfully");
    log_event(ip, port, pid, g_session.username, "STORE", "OK");
}

/* ─── Main client session handler (runs in child) ───────── */
static void handle_client(int cfd, struct sockaddr_in *caddr) {
    pid_t pid = getpid();
    char  ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &caddr->sin_addr, ip, sizeof(ip));
    int   port = ntohs(caddr->sin_port);

    /* Init rate limiter */
    g_rate_start = time(NULL);
    g_req_count  = 0;

    /* Greeting */
    send_ok(cfd, "100",
            "Welcome to IE2102 Server. SID:" SID
            " | Commands: REGISTER LOGIN LOGOUT WHOAMI ECHO TIME STORE");

    log_event(ip, port, pid, NULL, "CONNECT", "OK");

    char payload[MAX_PAYLOAD + 16];

    while (1) {
        int r = read_framed(cfd, payload, sizeof(payload));
        if (r == 0) {
            log_event(ip, port, pid,
                      g_session.valid ? g_session.username : NULL,
                      "DISCONNECT", "client closed connection");
            break;
        }
        if (r == -1) {
            send_err(cfd, "400", "Invalid framing. Use LEN:<n>\\n<payload>");
            log_event(ip, port, pid, NULL, "FRAME_ERR", "invalid header");
            continue;
        }
        if (r == -2) {
            send_err(cfd, "413", "Payload too large (max 4096 bytes)");
            log_event(ip, port, pid, NULL, "FRAME_ERR", "oversized payload");
            continue;
        }

        /* Rate limiting */
        time_t now = time(NULL);
        if (now - g_rate_start > RATE_WINDOW) {
            g_rate_start = now;
            g_req_count  = 0;
        }
        g_req_count++;
        if (g_req_count > RATE_LIMIT_MAX) {
            send_err(cfd, "429", "Rate limit exceeded. Please wait.");
            log_event(ip, port, pid, NULL, "RATE_LIMIT", "exceeded");
            continue;
        }

        /* Parse command */
        char cmd[32], args[MAX_PAYLOAD];
        args[0] = 0;
        int parsed = sscanf(payload, "%31s %4095[^\n]", cmd, args);
        if (parsed < 1) { send_err(cfd, "400", "Empty command"); continue; }

        /* Dispatch */
        if      (strcmp(cmd, "REGISTER") == 0) handle_register(cfd, args, ip, port, pid);
        else if (strcmp(cmd, "LOGIN")    == 0) handle_login   (cfd, args, ip, port, pid);
        else if (strcmp(cmd, "LOGOUT")   == 0) handle_logout  (cfd,       ip, port, pid);
        else if (strcmp(cmd, "WHOAMI")   == 0) handle_whoami  (cfd,       ip, port, pid);
        else if (strcmp(cmd, "ECHO")     == 0) handle_echo    (cfd, args, ip, port, pid);
        else if (strcmp(cmd, "TIME")     == 0) handle_time    (cfd,       ip, port, pid);
        else if (strcmp(cmd, "STORE")    == 0) handle_store   (cfd, args, ip, port, pid);
        else if (strcmp(cmd, "QUIT")     == 0) {
            send_ok(cfd, "200", "Goodbye!");
            log_event(ip, port, pid,
                      g_session.valid ? g_session.username : NULL,
                      "QUIT", "OK");
            break;
        }
        else {
            send_err(cfd, "404", "Unknown command");
            log_event(ip, port, pid,
                      g_session.valid ? g_session.username : NULL,
                      cmd, "ERR unknown");
        }
    }

    close(cfd);
}

/* ─── SIGCHLD handler: reap zombie children ─────────────── */
static void sigchld_handler(int sig) {
    (void)sig;
    int saved_errno = errno;
    while (waitpid(-1, NULL, WNOHANG) > 0);
    errno = saved_errno;
}

/* ─── SIGINT / SIGTERM: graceful shutdown ───────────────── */
static volatile sig_atomic_t g_running = 1;
static void sigterm_handler(int sig) { (void)sig; g_running = 0; }

/* ─── main ──────────────────────────────────────────────── */
int main(void) {
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    ensure_dirs();

    /* Set up signals */
    struct sigaction sa_chld = {0};
    sa_chld.sa_handler = sigchld_handler;
    sigemptyset(&sa_chld.sa_mask);
    sa_chld.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa_chld, NULL);

    signal(SIGINT,  sigterm_handler);
    signal(SIGTERM, sigterm_handler);

    /* Create TCP socket */
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) { perror("socket"); exit(1); }

    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in saddr = {0};
    saddr.sin_family      = AF_INET;
    saddr.sin_addr.s_addr = INADDR_ANY;
    saddr.sin_port        = htons(PORT);

    if (bind(sfd, (struct sockaddr *)&saddr, sizeof(saddr)) < 0) {
        perror("bind"); exit(1);
    }
    if (listen(sfd, 64) < 0) { perror("listen"); exit(1); }

    printf("[SID:%s] IE2102 Server started on port %d (REGNO: %s)\n",
           SID, PORT, REGNO);
    fflush(stdout);

    log_event("0.0.0.0", PORT, getpid(), NULL, "SERVER_START", "OK");

    while (g_running) {
        struct sockaddr_in caddr;
        socklen_t clen = sizeof(caddr);

        int cfd = accept(sfd, (struct sockaddr *)&caddr, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;   /* signal interrupted accept */
            perror("accept");
            continue;
        }

        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            close(cfd);
            continue;
        }

        if (pid == 0) {
            /* Child process */
            close(sfd);                    /* child doesn't need listen fd */
            handle_client(cfd, &caddr);
            exit(0);
        }

        /* Parent: close client fd and loop back to accept */
        close(cfd);
    }

    /* Graceful shutdown */
    close(sfd);
    printf("[SID:%s] Server shutting down.\n", SID);
    log_event("0.0.0.0", PORT, getpid(), NULL, "SERVER_STOP", "OK");
    return 0;
}
