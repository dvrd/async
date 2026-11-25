#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const int marks[] = {2, 3, 1, 0};

static int exchange(int fd, int version, int mark) {
    int level = version == 4 ? IPPROTO_IP : IPPROTO_IPV6;
    int type = version == 4 ? IP_TOS : IPV6_TCLASS;
    uint8_t payload[16] = {(uint8_t)mark};
    struct iovec data = {.iov_base = payload, .iov_len = 1};
    union { struct cmsghdr align; unsigned char bytes[128]; } control = {0};
    struct msghdr msg = {.msg_iov = &data, .msg_iovlen = 1,
                         .msg_control = control.bytes, .msg_controllen = CMSG_SPACE(sizeof(mark))};
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = level;
    header->cmsg_type = type;
    header->cmsg_len = CMSG_LEN(sizeof(mark));
    memcpy(CMSG_DATA(header), &mark, sizeof(mark));
    if (sendmsg(fd, &msg, 0) != 1) return -1;
    data.iov_len = sizeof(payload);
    msg.msg_controllen = sizeof(control.bytes);
    if (recvmsg(fd, &msg, 0) != 1 || payload[0] != mark || (msg.msg_flags & MSG_CTRUNC)) return -1;
#ifdef __APPLE__
    if (version == 4) type = IP_RECVTOS;
#endif
    unsigned matches = 0;
    for (header = CMSG_FIRSTHDR(&msg); header; header = CMSG_NXTHDR(&msg, header)) {
        if (header->cmsg_level != level || header->cmsg_type != type) continue;
        int value;
        if (header->cmsg_len == CMSG_LEN(1)) value = *CMSG_DATA(header);
        else if (header->cmsg_len == CMSG_LEN(sizeof(value))) memcpy(&value, CMSG_DATA(header), sizeof(value));
        else return -1;
        if ((value & 3) != mark) return -1;
        ++matches;
    }
    return matches == 1 ? 0 : -1;
}

static int check_marks(int version, int port) {
    int fd = socket(version == 4 ? AF_INET : AF_INET6, SOCK_DGRAM, 0);
    if (fd == -1) return -1;
    int one = 1, result = -1;
    struct timeval timeout = {.tv_sec = 2};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) goto done;
    if (version == 4) {
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
                                   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        if (setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof(one)) < 0 ||
            connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) goto done;
    } else {
        struct sockaddr_in6 addr = {.sin6_family = AF_INET6, .sin6_port = htons(port),
                                    .sin6_addr = IN6ADDR_LOOPBACK_INIT};
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof(one)) < 0 ||
            connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) goto done;
    }
    for (size_t i = 0; i < sizeof(marks)/sizeof(marks[0]); ++i) {
        if (exchange(fd, version, marks[i]) < 0) {
            fprintf(stderr, "IPv%d ECN echo failed for mark %d\n", version, marks[i]);
            goto done;
        }
    }
    result = 0;
done:
    close(fd);
    return result;
}

static int run_fixture(const char *fixture, int version) {
    int channel[2];
    if (pipe(channel) < 0) return -1;
    pid_t child = fork();
    if (child == 0) {
        close(channel[0]);
        if (dup2(channel[1], STDOUT_FILENO) < 0) _exit(126);
        close(channel[1]);
        execl(fixture, fixture, version == 4 ? "4" : "6", (char *)NULL);
        _exit(127);
    }
    close(channel[1]);
    if (child < 0) { close(channel[0]); return -1; }
    FILE *out = fdopen(channel[0], "r");
    struct pollfd ready = {.fd = channel[0], .events = POLLIN};
    char line[32], *end;
    int result = -1;
    if (out && poll(&ready, 1, 3000) > 0 && fgets(line, sizeof(line), out)) {
        long port = strtol(line, &end, 10);
        if (strcmp(end, "\n") == 0 && port > 0 && port <= 65535)
            result = check_marks(version, (int)port);
    }
    if (out) fclose(out); else close(channel[0]);
    int status;
    for (int i = 0; result == 0 && i < 300; ++i) {
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
        if (waited < 0 && errno != EINTR) return -1;
        nanosleep(&(struct timespec){.tv_nsec = 10000000}, NULL);
    }
    kill(child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 2 || run_fixture(argv[1], 4) || run_fixture(argv[1], 6)) return 1;
#ifdef __APPLE__
    const char *platform = "darwin";
#else
    const char *platform = "linux";
#endif
    printf("{\"platform\":\"%s\",\"independent_c_peer\":[", platform);
    for (int version = 4; version <= 6; version += 2)
        for (size_t i = 0; i < sizeof(marks)/sizeof(marks[0]); ++i)
            printf("%s{\"ip\":%d,\"ecn\":%d,\"echo\":true}", version == 4 && i == 0 ? "" : ",", version, marks[i]);
    puts("]}");
    return 0;
}
