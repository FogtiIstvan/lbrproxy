/*
 * lbproxy.c - mini reverse proxy és load balancer WAF-szűréssel (Linux Programozás házi feladat)
 * PARANCSSOR: lbproxy [-f | -d] [-c <konfig>] <port> <ip:port> [<ip:port> ...]   (1-8 IPv4 backend)
 *   -f előtér (alapértelmezett), -d daemon mód. Kilépési kód: 0 rendben, 1 paraméter/konfig hiba, 2 indítási hiba.
 * KONFIG: soronként "kulcs érték" (max. 255 karakter, '#': megjegyzés). Kulcsok (alapérték): user, group,
 *   max_conn (200), rate_limit N T (50 10), header_timeout (10), idle_timeout (30), backend_down_sec (10),
 *   log_file (stderr; -d módban kötelező)
 * KÉRÉS (sorvég csak CRLF, a fej max. 8192 bájt):
 *   <GET|HEAD|POST> SP </útvonal> SP <HTTP/1.0|HTTP/1.1> CRLF *(<fejlécsor> CRLF) CRLF [törzs]
 *   A backend "<METÓDUS> <útvonal> HTTP/1.0" sort, majd "X-Forwarded-For: <kliens IP>" sort kap, a többi
 *   változatlan. WAF: ha a kérés-cél egyszeri URL-dekódolás után "../"-t tartalmaz, a válasz 403.
 * NAPLÓSOR: <ÉÉÉÉ-HH-NNTóó:pp:mm±hhmm> lbproxy[<pid>]: src=<IP> req="<kérés-sor>" action=<akció> [backend=<ip:port>]
 *   akció: pass, waf_block, rate_limit, conn_limit, bad_request, method_denied, no_backend
 * HIBAVÁLASZ (400, 403, 405, 408, 429, 431, 503): HTTP/1.0 <kód> <szöveg>\r\n Content-Type: text/plain\r\n
 *   Content-Length: <n>\r\n [Allow: GET, HEAD, POST\r\n | Retry-After: <T>\r\n] Connection: close\r\n \r\n <szöveg>\n
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <poll.h>
#include <pwd.h>
#include <grp.h>
#include <semaphore.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <arpa/inet.h>

#define MAX_BACKENDS     8
#define HEADER_MAX       8192   /* a kérésfej legnagyobb mérete */
#define RATE_TABLE_SIZE  256    /* ennyi IP-t tart nyilván a rate limit */
#define CONNECT_TIMEOUT  2000   /* a backend connect időkorlátja (ms) */
#define REQ_LOG_MAX      200    /* a naplóba írt kérés-sor legnagyobb hossza */
#define WAF_RULE         "../"  /* a beégetett WAF-szabály: path traversal */

struct backend { struct sockaddr_in addr; char name[32]; };         /* name: "ip:port" a naplóhoz */
struct rate_entry { in_addr_t ip; time_t window_start; int count; }; /* csak a szülő használja */
struct shared_data {                    /* közös memória (mmap), a szemafor védi */
    sem_t lock;
    int next_backend;                   /* round robin index */
    time_t down_until[MAX_BACKENDS];    /* eddig az időpontig kimarad a backend */
};

/* Beállítások (alapértékekkel) és futás közbeni állapot */
int listen_port, daemon_mode = 0, backend_count = 0, config_line = 0;   /* config_line: az olvasott sor */
struct backend backends[MAX_BACKENDS];
char user_name[256] = "", group_name[256] = "", log_path[256] = "";
int max_conn = 200, rate_n = 50, rate_t = 10, header_timeout = 10, idle_timeout = 30, backend_down_sec = 10;
char *config_path = NULL;
int log_fd = 2;                         /* naplófájl, alapból a standard hibakimenet */
struct shared_data *shared;
struct rate_entry rate_table[RATE_TABLE_SIZE];
int client_fd;                          /* az éppen kezelt kliens; a naplóhoz a címe és a kérés-sora */
char client_ip[INET_ADDRSTRLEN], log_req[REQ_LOG_MAX + 1];
volatile sig_atomic_t stop_requested = 0, active_children = 0;  /* a jelzéskezelők írják */

void die(int code, const char *msg, const char *detail) {   /* 1: paraméterhiba, 2: indítási hiba */
    fprintf(stderr, "lbproxy: %s%s\n", msg, detail);
    exit(code);
}

void config_error(const char *msg) {
    fprintf(stderr, "lbproxy: %s:%d: %s\n", config_path, config_line, msg);
    exit(1);
}

int parse_number(const char *s, int min, int max) {     /* csak számjegyek, min és max között; hiba: -1 */
    int i;
    if (s[0] == '\0' || strlen(s) > 9) return -1;
    for (i = 0; s[i] != '\0'; i++)
        if (!isdigit((unsigned char)s[i])) return -1;
    if (atoi(s) < min || atoi(s) > max) return -1;
    return atoi(s);
}

int config_number(const char *s, int min, int max) {
    int value = parse_number(s, min, max);
    if (value < 0) config_error("hibás vagy tartományon kívüli szám");
    return value;
}

void read_config(void) {
    FILE *f = fopen(config_path, "r");
    char line[300], *key, *val1, *val2, *rest;
    int need;
    if (f == NULL) die(1, config_path, ": a konfigurációs fájl nem nyitható meg");
    while (fgets(line, sizeof(line), f) != NULL) {
        config_line++;
        if (strchr(line, '\n') == NULL && !feof(f)) config_error("túl hosszú sor");
        line[strcspn(line, "\r\n")] = '\0';             /* a sorvég (LF vagy CRLF) levágása */
        if (strlen(line) > 255) config_error("túl hosszú sor");
        key = strtok(line, " \t");                      /* szavakra bontás */
        if (key == NULL || key[0] == '#') continue;     /* üres sor vagy megjegyzés */
        val1 = strtok(NULL, " \t");
        val2 = strtok(NULL, " \t");
        rest = strtok(NULL, " \t");
        need = 1;                                       /* ennyi érték kell a kulcs után */
        if (strcmp(key, "rate_limit") == 0) need = 2;
        if (val1 == NULL || (need == 2 && val2 == NULL)) config_error("hiányzó érték");
        if (rest != NULL || (need == 1 && val2 != NULL)) config_error("felesleges érték");
        if (strcmp(key, "user") == 0) strcpy(user_name, val1);
        else if (strcmp(key, "group") == 0) strcpy(group_name, val1);
        else if (strcmp(key, "log_file") == 0) strcpy(log_path, val1);
        else if (strcmp(key, "max_conn") == 0) max_conn = config_number(val1, 1, 1024);
        else if (strcmp(key, "header_timeout") == 0) header_timeout = config_number(val1, 1, 300);
        else if (strcmp(key, "idle_timeout") == 0) idle_timeout = config_number(val1, 1, 3600);
        else if (strcmp(key, "backend_down_sec") == 0) backend_down_sec = config_number(val1, 1, 3600);
        else if (strcmp(key, "rate_limit") == 0) {
            rate_n = config_number(val1, 1, 100000);
            rate_t = config_number(val2, 1, 3600);
        } else config_error("ismeretlen kulcs");
    }
    fclose(f);
    if (group_name[0] != '\0' && user_name[0] == '\0')
        die(1, config_path, ": a group csak a user-rel együtt adható meg");
}

void add_backend(const char *text) {    /* egy "A.B.C.D:port" alakú backend cím feldolgozása */
    struct backend *b = &backends[backend_count];
    const char *colon = strchr(text, ':');
    char ip[16] = "";
    int port = -1;
    if (colon != NULL && colon - text <= 15) {
        memcpy(ip, text, colon - text);
        ip[colon - text] = '\0';
        if (inet_pton(AF_INET, ip, &b->addr.sin_addr) == 1) port = parse_number(colon + 1, 1, 65535);
    }
    if (port < 0) die(1, "hibás backend cím (A.B.C.D:port kell): ", text);
    if (port == listen_port && (strncmp(ip, "127.", 4) == 0 || strcmp(ip, "0.0.0.0") == 0))
        die(1, "a backend nem lehet maga a proxy: ", text);     /* különben önmagának továbbítana */
    b->addr.sin_family = AF_INET;
    b->addr.sin_port = htons(port);
    snprintf(b->name, sizeof(b->name), "%s:%d", ip, port);
    backend_count++;
}

void parse_args(int argc, char *argv[]) {
    int opt, i, foreground = 0, bad = 0;
    while ((opt = getopt(argc, argv, "fdc:")) != -1) {
        if (opt == 'f') foreground = 1;
        else if (opt == 'd') daemon_mode = 1;
        else if (opt == 'c') config_path = optarg;
        else bad = 1;
    }
    if (bad || (foreground && daemon_mode) || argc - optind < 2)
        die(1, "használat: lbproxy [-f | -d] [-c <konfig>] <port> <ip:port> [<ip:port> ...]", "");
    if (argc - optind - 1 > MAX_BACKENDS) die(1, "legfeljebb 8 backend adható meg", "");
    listen_port = parse_number(argv[optind], 1, 65535);
    if (listen_port < 0) die(1, "hibás port: ", argv[optind]);
    for (i = optind + 1; i < argc; i++) add_backend(argv[i]);
    if (config_path != NULL) read_config();
    if (daemon_mode && log_path[0] == '\0') die(1, "-d módban a konfigurációban kötelező a log_file", "");
}

void write_log(const char *action, const char *backend) {  /* egy naplósor egyetlen write hívással */
    char stamp[64], line[600];
    time_t now = time(NULL);
    struct tm tm_now;
    int len;
    localtime_r(&now, &tm_now);
    strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S%z", &tm_now);
    len = snprintf(line, sizeof(line), "%s lbproxy[%d]: src=%s req=\"%s\" action=%s",
                   stamp, (int)getpid(), client_ip, log_req, action);
    if (backend != NULL) len = len + snprintf(line + len, sizeof(line) - len, " backend=%s", backend);
    line[len] = '\n';
    if (write(log_fd, line, len + 1) < 0) perror("lbproxy: napló");    /* O_APPEND: a sorok nem keverednek */
}

int find_text(const char *buf, int len, const char *pattern) {  /* a pattern helye a buf-ban, vagy -1 */
    int i, plen = strlen(pattern);
    for (i = 0; i + plen <= len; i++)
        if (memcmp(buf + i, pattern, plen) == 0) return i;
    return -1;
}

/* A kérés-sor a naplóhoz: max. 200 bájt, nem nyomtatható karakter, '"' és '\' helyett '?'; ha nincs meg: "-" */
void make_log_request(const char *buf, int len) {
    int i, end = find_text(buf, len, "\r\n");
    if (end < 0) { strcpy(log_req, "-"); return; }
    if (end > REQ_LOG_MAX) end = REQ_LOG_MAX;
    for (i = 0; i < end; i++) {
        if (buf[i] < 0x20 || buf[i] > 0x7e || buf[i] == '"' || buf[i] == '\\') log_req[i] = '?';
        else log_req[i] = buf[i];
    }
    log_req[end] = '\0';
}

void send_error(int code, int flags) {  /* a proxy saját hibaválasza (a formátum a fájl elején) */
    char msg[512], extra[64] = "";
    const char *text = "Service Unavailable";      /* 503 */
    int len;
    if (code == 400) text = "Bad Request";
    if (code == 403) text = "Forbidden";
    if (code == 408) text = "Request Timeout";
    if (code == 431) text = "Request Header Fields Too Large";
    if (code == 405) { text = "Method Not Allowed"; strcpy(extra, "Allow: GET, HEAD, POST\r\n"); }
    if (code == 429) { text = "Too Many Requests"; snprintf(extra, sizeof(extra), "Retry-After: %d\r\n", rate_t); }
    len = snprintf(msg, sizeof(msg), "HTTP/1.0 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                   "%sConnection: close\r\n\r\n%s\n", code, text, (int)strlen(text) + 1, extra, text);
    send(client_fd, msg, len, flags);
}

void reject_client(int code, const char *action) {  /* a szülő elutasítja a kapcsolatot (429 vagy 503) */
    char junk[HEADER_MAX];
    send_error(code, MSG_DONTWAIT);     /* a szülő nem blokkolhat egy lassú kliens miatt */
    write_log(action, NULL);
    recv(client_fd, junk, sizeof(junk), MSG_DONTWAIT);    /* a megérkezett kérés eldobása (ne legyen RST) */
    close(client_fd);
}

void child_error(int code, const char *action) {    /* a gyerek hibaválasza, majd kilépés */
    char junk[4096];
    struct pollfd pfd;
    time_t start = time(NULL);
    write_log(action, NULL);
    send_error(code, 0);
    shutdown(client_fd, SHUT_WR);       /* az írási irány lezárása */
    pfd.fd = client_fd;
    pfd.events = POLLIN;
    while (time(NULL) - start < 2 && poll(&pfd, 1, 1000) > 0)     /* a maradék adat olvasása rövid ideig, */
        if (read(client_fd, junk, sizeof(junk)) <= 0) break;    /* különben a close RST-t küldhetne */
    exit(0);
}

int url_decode(const char *in, char *out) {     /* egyszeri URL-dekódolás a WAF-hoz; %00 esetén -1 */
    unsigned int value;
    int i = 0, j = 0;
    while (in[i] != '\0') {
        out[j] = in[i];                 /* alapból változatlan (az érvénytelen %-jelsorozat is) */
        if (in[i] == '%' && isxdigit((unsigned char)in[i + 1]) && isxdigit((unsigned char)in[i + 2])) {
            sscanf(in + i + 1, "%2x", &value);      /* érvényes %XX: a két hexa számjegy értéke */
            if (value == 0) return -1;
            out[j] = value;
            i = i + 2;
        }
        i++;
        j++;
    }
    out[j] = '\0';
    return 0;
}

int write_all(int fd, const char *data, int len) {  /* a teljes puffer kiírása; hiba esetén -1 */
    int n;
    while (len > 0) {
        n = write(fd, data, len);
        if (n <= 0) return -1;
        data = data + n;
        len = len - n;
    }
    return 0;
}

int connect_with_timeout(struct sockaddr_in *addr) {   /* nem blokkoló connect, max. 2 s; hiba: -1 */
    struct pollfd pfd;
    int fd = socket(AF_INET, SOCK_STREAM, 0), flags, err = 1;      /* err: 0, ha sikerült */
    socklen_t err_len = sizeof(err);
    if (fd < 0) return -1;
    flags = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    if (connect(fd, (struct sockaddr *)addr, sizeof(*addr)) == 0) {
        err = 0;
    } else if (errno == EINPROGRESS) {
        pfd.fd = fd;
        pfd.events = POLLOUT;
        if (poll(&pfd, 1, CONNECT_TIMEOUT) > 0)                          /* 0: időtúllépés */
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len);       /* a connect eredménye */
    }
    if (err != 0) { close(fd); return -1; }
    fcntl(fd, F_SETFL, flags);          /* vissza blokkoló módba */
    return fd;
}

int connect_backend(int *chosen) {      /* round robin a közös memória alapján; hiba: -1 */
    int attempt, k, i, index, fd;
    for (attempt = 0; attempt < backend_count; attempt++) {
        index = -1;
        sem_wait(&shared->lock);
        for (k = 0; k < backend_count && index < 0; k++) {     /* a következő élő backend */
            i = (shared->next_backend + k) % backend_count;
            if (shared->down_until[i] <= time(NULL)) index = i;
        }
        if (index >= 0) shared->next_backend = (index + 1) % backend_count;
        sem_post(&shared->lock);
        if (index < 0) return -1;       /* minden backend kiesett */
        fd = connect_with_timeout(&backends[index].addr);
        if (fd >= 0) { *chosen = index; return fd; }
        sem_wait(&shared->lock);        /* a sikertelen backend backend_down_sec-re kimarad */
        shared->down_until[index] = time(NULL) + backend_down_sec;
        sem_post(&shared->lock);
    }
    return -1;
}

void forward(int bfd) {     /* kétirányú továbbítás a backend zárásáig, hibáig vagy idle_timeout tétlenségig */
    struct pollfd fds[2];
    char data[16384];
    int n;
    fds[0].fd = client_fd;
    fds[0].events = POLLIN;
    fds[1].fd = bfd;
    fds[1].events = POLLIN;
    while (poll(fds, 2, idle_timeout * 1000) > 0) {
        if (fds[1].revents != 0) {      /* backend -> kliens; ha a backend lezárt, kész */
            n = read(bfd, data, sizeof(data));
            if (n <= 0 || write_all(client_fd, data, n) < 0) return;
        }
        if (fds[0].revents != 0) {      /* kliens -> backend (a kérés törzse) */
            n = read(client_fd, data, sizeof(data));
            if (n > 0 && write_all(bfd, data, n) < 0) return;
            if (n <= 0) {               /* a kliens befejezte a küldést, de a választ még várjuk */
                shutdown(bfd, SHUT_WR);
                fds[0].fd = -1;         /* a negatív leírót a poll kihagyja */
            }
        }
    }
}

void handle_client(void) {      /* a gyerekfolyamat teljes munkája; nem tér vissza, mindig exit-tel ér véget */
    char buf[HEADER_MAX], decoded[HEADER_MAX], first[2 * HEADER_MAX];
    char *method = buf, *target, *version = NULL;
    int len = 0, header_len = -1, line_len, n, left, bfd, chosen = 0;
    time_t start = time(NULL);
    struct pollfd pfd;
    pfd.fd = client_fd;
    pfd.events = POLLIN;

    /* 1. A fej beolvasása \r\n\r\n-ig, az accept-től számított header_timeout-on belül */
    while (header_len < 0) {
        make_log_request(buf, len);
        if (len >= HEADER_MAX) child_error(431, "bad_request");
        left = header_timeout - (time(NULL) - start);
        if (left <= 0 || poll(&pfd, 1, left * 1000) <= 0) child_error(408, "bad_request");
        n = read(client_fd, buf + len, HEADER_MAX - len);
        if (n <= 0) { write_log("bad_request", NULL); exit(0); }   /* a kliens bontott: nincs válasz */
        len = len + n;
        n = find_text(buf, len, "\r\n\r\n");
        if (n >= 0) header_len = n + 4;
    }
    make_log_request(buf, len);

    /* 2. 400: NUL bájt a fejben, nem három mező, rossz kérés-cél vagy verzió, %00 a kérés-célban */
    if (memchr(buf, '\0', header_len) != NULL) child_error(400, "bad_request");
    line_len = find_text(buf, len, "\r\n");
    buf[line_len] = '\0';               /* a kérés-sor szétvágása helyben (a buf többi része marad) */
    target = strchr(method, ' ');
    if (target != NULL) { *target = '\0'; target++; version = strchr(target, ' '); }
    if (version != NULL) { *version = '\0'; version++; }
    if (version == NULL || method[0] == '\0' || target[0] != '/') child_error(400, "bad_request");
    if (strcmp(version, "HTTP/1.0") != 0 && strcmp(version, "HTTP/1.1") != 0) child_error(400, "bad_request");
    if (url_decode(target, decoded) < 0) child_error(400, "bad_request");

    /* 3. Metódus (405), WAF (403), backend választás (503, ha egyik sem érhető el) */
    if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0 && strcmp(method, "POST") != 0)
        child_error(405, "method_denied");
    if (strstr(decoded, WAF_RULE) != NULL) child_error(403, "waf_block");
    bfd = connect_backend(&chosen);
    if (bfd < 0) child_error(503, "no_backend");
    write_log("pass", backends[chosen].name);

    /* 4. Új kérés-sor HTTP/1.0-val és X-Forwarded-For, majd a fej többi része és a törzs változatlanul */
    n = snprintf(first, sizeof(first), "%s %s HTTP/1.0\r\nX-Forwarded-For: %s\r\n", method, target, client_ip);
    memcpy(first + n, buf + line_len + 2, len - line_len - 2);     /* egyetlen írással megy el */
    if (write_all(bfd, first, n + len - line_len - 2) == 0) forward(bfd);
    exit(0);                            /* az exit a nyitott leírókat is lezárja */
}

int rate_limit_ok(in_addr_t ip) {       /* fix ablakos rate limit: 1, ha az IP belefér a kvótába */
    int i, slot = 0;
    time_t now = time(NULL);
    for (i = 0; i < RATE_TABLE_SIZE; i++) {     /* az IP bejegyzése, vagy a legrégebbi (az üresé 0) */
        if (rate_table[i].ip == ip) { slot = i; break; }
        if (rate_table[i].window_start < rate_table[slot].window_start) slot = i;
    }
    if (rate_table[slot].ip != ip || now - rate_table[slot].window_start >= rate_t) {
        rate_table[slot].ip = ip;               /* új bejegyzés vagy új ablak */
        rate_table[slot].window_start = now;
        rate_table[slot].count = 0;
    }
    if (rate_table[slot].count >= rate_n) return 0;
    rate_table[slot].count++;
    return 1;
}

void on_stop_signal(int sig) {          /* SIGTERM, SIGINT */
    (void)sig;                          /* a paramétert nem használjuk */
    stop_requested = 1;
}

void on_child_signal(int sig) {         /* SIGCHLD: a befejeződött gyerekek aratása */
    int saved_errno = errno;            /* a waitpid ne rontsa el a főprogram errno-ját */
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0) active_children--;
    errno = saved_errno;
}

void drop_privileges(void) {    /* a bind után; végül ellenőrzi, hogy a root jog nem kapható vissza */
    struct passwd *pw;
    struct group *gr;
    gid_t gid;

    if (user_name[0] == '\0' && getuid() == 0) fprintf(stderr, "lbproxy: figyelmeztetés: rootként fut\n");
    if (user_name[0] != '\0' && getuid() != 0) fprintf(stderr, "lbproxy: figyelmeztetés: nem root, nincs váltás\n");
    
    /* Csak akkor tud a program jogosultságot váltani, ha rootként lett elindítva és van megadva új felhasználó, akinek a nevében futnia kell. */
    if (user_name[0] == '\0' || getuid() != 0) return;

    /* /etc/passwd alapján a felhasználó adatainak lekérése */
    pw = getpwnam(user_name);
    if (pw == NULL) die(2, "ismeretlen felhasználó: ", user_name);
    gid = pw->pw_gid;  /* alapból a felhasználó elsődleges csoportja */

    if (group_name[0] != '\0') {
        gr = getgrnam(group_name);
        if (gr == NULL) die(2, "ismeretlen csoport: ", group_name);
        gid = gr->gr_gid;
    }
    if (initgroups(user_name, gid) != 0) die(2, "initgroups: ", strerror(errno));
    if (setgid(gid) != 0) die(2, "setgid: ", strerror(errno));

    /* Az új felhasználó beállítása uid-val */
    if (setuid(pw->pw_uid) != 0) die(2, "setuid: ", strerror(errno));
    /* Itt ellenőrzöm, hogy a root jog nem kapható vissza */
    if (setuid(0) == 0) die(2, "a root jog visszaszerezhető", "");
}

void daemonize(void) {                  /* az előadásban ismertetett lépések */
    pid_t pid = fork();
    int fd, i;
    if (pid < 0) die(2, "fork: ", strerror(errno));
    if (pid > 0) exit(0);               /* a szülő kilép, a gyerek fut tovább */
    setsid();                           /* új session, nincs vezérlő terminál */
    umask(0);
    if (chdir("/") != 0) die(2, "chdir: ", strerror(errno));
    fd = open("/dev/null", O_RDWR);     /* a 0-2 leírók /dev/null-ra kerülnek (nem csak lezárjuk */
    if (fd < 0) die(2, "/dev/null: ", strerror(errno));     /* őket), hogy socket ne kapja meg őket */
    for (i = 0; i <= 2; i++) dup2(fd, i);
    if (fd > 2) close(fd);
}

int main(int argc, char *argv[]) {
    struct sockaddr_in addr;
    struct sigaction sa;
    socklen_t addr_len;
    sigset_t child_set;
    int lfd, yes = 1;
    pid_t pid;

    parse_args(argc, argv);             /* 1-2. paraméterek és konfigurációs fájl */

    /* 3. Naplófájl (még root joggal; a gyerekek öröklik a leírót) */
    if (log_path[0] != '\0') log_fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0640);
    if (log_fd < 0) die(2, log_path, ": a naplófájl nem nyitható meg");

    /* 4. Közös memória és szemafor (2. paraméter 1: folyamatok között, kezdőérték 1: szabad) */
    shared = mmap(NULL, sizeof(struct shared_data), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) die(2, "mmap: ", strerror(errno));
    if (sem_init(&shared->lock, 1, 1) != 0) die(2, "sem_init: ", strerror(errno));

    /* 5. socket, bind, listen (minden IPv4 címen) */
    lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) die(2, "socket: ", strerror(errno));
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(listen_port);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) die(2, "bind: ", strerror(errno));
    if (listen(lfd, 128) < 0) die(2, "listen: ", strerror(errno));

    drop_privileges();                  /* 6. jogosultságleadás */

    if (daemon_mode) daemonize();       /* 7. daemonizálás */

    /* 8. Jelzéskezelők. SIGTERM/SIGINT SA_RESTART nélkül, hogy a blokkolt accept megszakadjon. */
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_stop_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
    sa.sa_handler = on_child_signal;
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa, NULL);
    sigemptyset(&child_set);
    sigaddset(&child_set, SIGCHLD);

    /* Accept-ciklus: fogadás, limitek, fork. A szülő a kliensek adatforgalmán sosem blokkol. */
    while (!stop_requested) {
        addr_len = sizeof(addr);
        client_fd = accept(lfd, (struct sockaddr *)&addr, &addr_len);
        if (client_fd < 0) continue;    /* pl. SIGTERM szakította meg (EINTR) */
        inet_ntop(AF_INET, &addr.sin_addr, client_ip, sizeof(client_ip));
        strcpy(log_req, "-");           /* a szülő nem olvassa a kérést */
        if (active_children >= max_conn) { reject_client(503, "conn_limit"); continue; }
        if (!rate_limit_ok(addr.sin_addr.s_addr)) { reject_client(429, "rate_limit"); continue; }
        sigprocmask(SIG_BLOCK, &child_set, NULL);   /* a számláló növelése alatt ne fusson a SIGCHLD kezelő */
        pid = fork();
        if (pid == 0) {                 /* gyerek: alapértelmezett SIGTERM/SIGINT, nem kell a figyelő socket */
            sigprocmask(SIG_UNBLOCK, &child_set, NULL);
            signal(SIGTERM, SIG_DFL);
            signal(SIGINT, SIG_DFL);
            close(lfd);
            handle_client();
        }
        if (pid > 0) active_children++;
        else perror("lbproxy: fork");
        sigprocmask(SIG_UNBLOCK, &child_set, NULL);
        close(client_fd);               /* a kapcsolatot már a gyerek kezeli */
    }

    close(lfd);                         /* rendezett leállás: nem fogadunk több kapcsolatot */
    return 0;
}
