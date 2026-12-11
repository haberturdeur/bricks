#pragma once

// Host-side Linux socket adapter. Do not include this header in ESP-IDF firmware.
#include "bricks/disnet/stream_link.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace bricks::disnet::mesh {

/// Owns one nonblocking connected socket (TCP or AF_UNIX). The owner retries failed connections.
class SocketStream final : public ByteStream {
  public:
    ~SocketStream() override {
        close();
    }

    SocketStream() = default;
    SocketStream(const SocketStream&) = delete;
    SocketStream& operator=(const SocketStream&) = delete;

    /// Takes ownership even on failure. fd must already be connected.
    bool adopt(int fd) {
        close();
        m_fd = fd;
        if (m_fd < 0)
            return false;

        const int flags = ::fcntl(m_fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(m_fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            m_error = errno;
            close();
            return false;
        }

        m_connected = true;
        m_error = 0;
        return true;
    }

    /// Numeric IPv4 only: never blocks on DNS or connection establishment.
    bool connect_ipv4(const char* address, std::uint16_t port) {
        close();
        sockaddr_in remote{};
        remote.sin_family = AF_INET;
        remote.sin_port = htons(port);
        if (!address || ::inet_pton(AF_INET, address, &remote.sin_addr) != 1) {
            m_error = EINVAL;
            return false;
        }

        m_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (m_fd < 0) {
            m_error = errno;
            return false;
        }

        const int result = ::connect(m_fd, reinterpret_cast<sockaddr*>(&remote), sizeof(remote));
        if (result == 0) {
            m_connected = true;
            m_error = 0;
            return true;
        }

        if (errno == EINPROGRESS) {
            m_connecting = true;
            m_error = 0;
            return true;
        }

        m_error = errno;
        close();
        return false;
    }

    void poll(std::uint64_t) override {
        if (!m_connecting)
            return;

        pollfd descriptor{m_fd, POLLOUT, 0};
        const int result = ::poll(&descriptor, 1, 0);
        if (result < 0 && errno == EINTR)
            return;

        if (result < 0) {
            m_error = errno;
            close();
            return;
        }

        if (!result)
            return;

        int error = 0;
        socklen_t length = sizeof(error);
        if (::getsockopt(m_fd, SOL_SOCKET, SO_ERROR, &error, &length) < 0)
            error = errno;

        if (error) {
            m_error = error;
            close();
            return;
        }

        m_connecting = false;
        m_connected = true;
    }

    State state() const override {
        return {m_connected, m_generation};
    }

    int last_error() const {
        return m_error;
    }

    std::ptrdiff_t read(std::span<std::uint8_t> out) override {
        if (!m_connected)
            return -1;

        const auto result = ::recv(m_fd, out.data(), out.size(), 0);
        if (result > 0)
            return result;

        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return 0;

        m_error = result < 0 ? errno : 0;
        close();
        return -1;
    }

    std::ptrdiff_t write(std::span<const std::uint8_t> bytes) override {
        if (!m_connected)
            return -1;

        const auto result = ::send(m_fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (result >= 0)
            return result;

        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;

        m_error = errno;
        close();
        return -1;
    }

    void close() override {
        if (m_fd >= 0)
            ::close(m_fd);

        m_fd = -1;
        m_connected = m_connecting = false;
        ++m_generation;
    }

  private:
    int m_fd = -1, m_error = 0;
    bool m_connected = false, m_connecting = false;
    std::uint64_t m_generation = 0;
};

} // namespace bricks::disnet::mesh
