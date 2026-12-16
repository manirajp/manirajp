#include <cerrno>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <cstdlib>

#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <fcntl.h>
#include <unistd.h>

static void usage(const char* name) {
    std::cerr << "Usage: " << name << " HOST PORT [--timeout MILLISECONDS]\n";
}

int main(int argc, char** argv) {
    if (argc != 3 && argc != 5) { usage(argv[0]); return 2; }

    const std::string host = argv[1];
    char* end = nullptr;
    errno = 0;
    const long port_num = std::strtol(argv[2], &end, 10);
    if (errno || !end || *end != '\0' || port_num < 1 || port_num > 65535) {
        std::cerr << "Port must be an integer from 1 to 65535\n";
        return 2;
    }

    int timeout_ms = 3000;
    if (argc == 5) {
        if (std::string(argv[3]) != "--timeout") { usage(argv[0]); return 2; }
        errno = 0;
        const long parsed = std::strtol(argv[4], &end, 10);
        if (errno || !end || *end != '\0' || parsed < 100 || parsed > 30000) {
            std::cerr << "Timeout must be between 100 and 30000 ms\n";
            return 2;
        }
        timeout_ms = static_cast<int>(parsed);
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* result = nullptr;
    const std::string service = std::to_string(port_num);
    const int gai = getaddrinfo(host.c_str(), service.c_str(), &hints, &result);
    if (gai != 0) {
        std::cerr << "DNS resolution failed: " << gai_strerror(gai) << "\n";
        return 1;
    }

    std::cout << "NetShield - authorized TCP connectivity check\n"
              << "Target: " << host << ":" << port_num << "\n";

    bool connected = false;
    for (addrinfo* current = result; current != nullptr; current = current->ai_next) {
        char address[NI_MAXHOST]{};
        if (getnameinfo(current->ai_addr, current->ai_addrlen,
                        address, sizeof(address), nullptr, 0, NI_NUMERICHOST) != 0) {
            continue;
        }

        const int fd = socket(current->ai_family, current->ai_socktype, current->ai_protocol);
        if (fd < 0) continue;

        const int old_flags = fcntl(fd, F_GETFL, 0);
        if (old_flags < 0 || fcntl(fd, F_SETFL, old_flags | O_NONBLOCK) < 0) {
            close(fd);
            continue;
        }

        const auto start = std::chrono::steady_clock::now();
        int rc = connect(fd, current->ai_addr, current->ai_addrlen);
        if (rc < 0 && errno == EINPROGRESS) {
            fd_set write_set;
            FD_ZERO(&write_set);
            FD_SET(fd, &write_set);
            timeval tv{};
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            rc = select(fd + 1, nullptr, &write_set, nullptr, &tv);
            if (rc > 0) {
                int socket_error = 0;
                socklen_t len = sizeof(socket_error);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &len) < 0)
                    socket_error = errno;
                if (socket_error != 0) { errno = socket_error; rc = -1; }
            } else if (rc == 0) {
                errno = ETIMEDOUT;
                rc = -1;
            } else {
                rc = -1;
            }
        }

        const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - start).count();

        if (rc == 0) {
            std::cout << "Resolved address: " << address << "\n"
                      << "Result: reachable\n"
                      << "Connect time: " << (elapsed / 1000.0) << " ms\n";
            connected = true;
            close(fd);
            break;
        }

        std::cerr << "Address " << address << ": " << std::strerror(errno) << "\n";
        close(fd);
    }

    freeaddrinfo(result);
    if (!connected) {
        std::cout << "Result: connection unsuccessful (check DNS, routing, firewall and service state)\n";
        return 1;
    }
    return 0;
}
