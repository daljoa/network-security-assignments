#include <algorithm>
#include <chrono>
#include <cctype>
#include <cerrno>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <string_view>
#include <unordered_set>

#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

using Clock = std::chrono::steady_clock;

volatile std::sig_atomic_t g_running = 1;

std::unordered_set<std::string> g_blocked_sites;

struct Stats {
    uint64_t packets = 0;
    uint64_t http_requests = 0;
    uint64_t blocked = 0;
    uint64_t allowed = 0;
    uint64_t lookup_count = 0;
    uint64_t lookup_ns = 0;
};

Stats g_stats;

void usage() {
    std::printf("syntax : 1m-block <site list file>\n");
    std::printf("sample : 1m-block top-1m.csv\n");
}

void on_signal(int) {
    g_running = 0;
}

std::string trim(std::string_view value) {
    size_t begin = 0;
    while (begin < value.size() && std::isspace(static_cast<unsigned char>(value[begin]))) {
        begin++;
    }

    size_t end = value.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(value[end - 1]))) {
        end--;
    }

    return std::string(value.substr(begin, end - begin));
}

std::string lower_copy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string normalize_host(std::string_view raw_host) {
    std::string host = lower_copy(trim(raw_host));
    if (host.empty()) return {};

    if (host.front() == '"' && host.back() == '"' && host.size() >= 2) {
        host = host.substr(1, host.size() - 2);
    }

    if (!host.empty() && host.back() == '.') {
        host.pop_back();
    }

    if (host.empty()) return {};

    if (host.front() == '[') {
        size_t close = host.find(']');
        if (close != std::string::npos) return host.substr(0, close + 1);
        return host;
    }

    size_t first_colon = host.find(':');
    if (first_colon != std::string::npos && host.find(':', first_colon + 1) == std::string::npos) {
        host = host.substr(0, first_colon);
    }

    return host;
}

bool only_digits(std::string_view value) {
    if (value.empty()) return false;

    for (char ch : value) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) return false;
    }

    return true;
}

std::string parse_site_line(std::string line) {
    if (line.size() >= 3 &&
        static_cast<unsigned char>(line[0]) == 0xef &&
        static_cast<unsigned char>(line[1]) == 0xbb &&
        static_cast<unsigned char>(line[2]) == 0xbf) {
        line.erase(0, 3);
    }

    line = trim(line);
    if (line.empty()) return {};

    size_t comma = line.find(',');
    if (comma != std::string::npos && only_digits(std::string_view(line).substr(0, comma))) {
        line = line.substr(comma + 1);
    }

    return normalize_host(line);
}

long current_rss_kb() {
    std::ifstream status("/proc/self/status");
    std::string key;
    long value = 0;
    std::string unit;

    while (status >> key >> value >> unit) {
        if (key == "VmRSS:") return value;
    }

    return -1;
}

long peak_rss_kb() {
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0) return -1;
    return usage.ru_maxrss;
}

bool load_sites(const char* path) {
    std::ifstream file(path);
    if (!file) {
        std::perror(path);
        return false;
    }

    g_blocked_sites.max_load_factor(0.70f);
    g_blocked_sites.reserve(1000000);

    auto begin = Clock::now();
    std::string line;
    size_t loaded = 0;

    while (std::getline(file, line)) {
        std::string host = parse_site_line(line);
        if (host.empty()) continue;

        auto inserted = g_blocked_sites.insert(std::move(host));
        if (inserted.second) loaded++;
    }

    auto end = Clock::now();
    double ms = std::chrono::duration<double, std::milli>(end - begin).count();

    std::printf("[load] sites=%zu time=%.3f ms current_rss=%ld KB peak_rss=%ld KB buckets=%zu\n",
                loaded, ms, current_rss_kb(), peak_rss_kb(), g_blocked_sites.bucket_count());

    return true;
}

void print_lookup_benchmark(const std::string& host) {
    constexpr int repeat = 100000;
    bool found = false;

    auto begin = Clock::now();
    for (int i = 0; i < repeat; i++) {
        found = g_blocked_sites.find(host) != g_blocked_sites.end();
    }
    auto end = Clock::now();

    double ns = std::chrono::duration<double, std::nano>(end - begin).count() / repeat;
    std::printf("[lookup-test] host=%s result=%s avg=%.2f ns repeat=%d\n",
                host.c_str(), found ? "blocked" : "allowed", ns, repeat);
}

bool starts_with_no_case(std::string_view value, std::string_view prefix) {
    if (value.size() < prefix.size()) return false;

    for (size_t i = 0; i < prefix.size(); i++) {
        unsigned char lhs = static_cast<unsigned char>(value[i]);
        unsigned char rhs = static_cast<unsigned char>(prefix[i]);
        if (std::tolower(lhs) != std::tolower(rhs)) return false;
    }

    return true;
}

size_t find_line_end(std::string_view data, size_t pos) {
    size_t end = data.find('\n', pos);
    return end == std::string_view::npos ? data.size() : end;
}

std::string_view strip_trailing_cr(std::string_view line) {
    if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
    }
    return line;
}

bool extract_http_host(const uint8_t* payload, size_t payload_len, std::string& host) {
    std::string_view data(reinterpret_cast<const char*>(payload), payload_len);
    size_t request_line_end = find_line_end(data, 0);
    std::string_view request_line = strip_trailing_cr(data.substr(0, request_line_end));

    if (request_line.empty() || starts_with_no_case(request_line, "HTTP/")) return false;
    if (request_line.find(" HTTP/") == std::string_view::npos) return false;

    size_t pos = request_line_end;
    if (pos < data.size() && data[pos] == '\n') pos++;

    while (pos < data.size()) {
        size_t line_end = find_line_end(data, pos);
        std::string_view line = strip_trailing_cr(data.substr(pos, line_end - pos));

        if (line.empty()) return false;

        if (starts_with_no_case(line, "Host:")) {
            host = normalize_host(line.substr(5));
            return !host.empty();
        }

        pos = line_end;
        if (pos < data.size() && data[pos] == '\n') pos++;
    }

    return false;
}

bool contains_blocked_host(const std::string& host, uint64_t& elapsed_ns) {
    auto begin = Clock::now();
    bool found = g_blocked_sites.find(host) != g_blocked_sites.end();
    auto end = Clock::now();

    elapsed_ns = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(end - begin).count());
    g_stats.lookup_count++;
    g_stats.lookup_ns += elapsed_ns;
    return found;
}

void print_packet_info(const iphdr* ip, const tcphdr* tcp, const char* verdict,
                       const std::string& host, uint64_t lookup_ns) {
    char src_ip[INET_ADDRSTRLEN] = {};
    char dst_ip[INET_ADDRSTRLEN] = {};

    in_addr src{};
    in_addr dst{};
    src.s_addr = ip->saddr;
    dst.s_addr = ip->daddr;

    inet_ntop(AF_INET, &src, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &dst, dst_ip, sizeof(dst_ip));

    std::printf("[%s] %s:%u -> %s:%u host=%s lookup=%" PRIu64 " ns\n",
                verdict,
                src_ip,
                ntohs(tcp->source),
                dst_ip,
                ntohs(tcp->dest),
                host.c_str(),
                lookup_ns);
}

bool should_drop_packet(const uint8_t* packet, int packet_len) {
    g_stats.packets++;

    if (packet_len < static_cast<int>(sizeof(iphdr))) return false;

    const iphdr* ip = reinterpret_cast<const iphdr*>(packet);
    if (ip->version != 4 || ip->protocol != IPPROTO_TCP) return false;

    int ip_header_len = ip->ihl * 4;
    if (ip_header_len < static_cast<int>(sizeof(iphdr))) return false;
    if (packet_len < ip_header_len + static_cast<int>(sizeof(tcphdr))) return false;

    int ip_total_len = ntohs(ip->tot_len);
    if (ip_total_len <= 0 || ip_total_len > packet_len) {
        ip_total_len = packet_len;
    }

    const tcphdr* tcp = reinterpret_cast<const tcphdr*>(packet + ip_header_len);
    int tcp_header_len = tcp->doff * 4;
    if (tcp_header_len < static_cast<int>(sizeof(tcphdr))) return false;
    if (ip_total_len < ip_header_len + tcp_header_len) return false;

    const uint8_t* tcp_payload = packet + ip_header_len + tcp_header_len;
    int tcp_payload_len = ip_total_len - ip_header_len - tcp_header_len;
    if (tcp_payload_len <= 0) return false;

    std::string host;
    if (!extract_http_host(tcp_payload, static_cast<size_t>(tcp_payload_len), host)) {
        return false;
    }

    g_stats.http_requests++;

    uint64_t lookup_ns = 0;
    bool blocked = contains_blocked_host(host, lookup_ns);
    if (blocked) {
        g_stats.blocked++;
        print_packet_info(ip, tcp, "DROP", host, lookup_ns);
        return true;
    }

    g_stats.allowed++;
    if (g_stats.allowed <= 10 || g_stats.allowed % 1000 == 0) {
        print_packet_info(ip, tcp, "ACCEPT", host, lookup_ns);
    }

    return false;
}

uint32_t packet_id(struct nfq_data* nfad) {
    struct nfqnl_msg_packet_hdr* ph = nfq_get_msg_packet_hdr(nfad);
    if (ph == nullptr) return 0;
    return ntohl(ph->packet_id);
}

int on_packet(struct nfq_q_handle* qh, struct nfgenmsg*, struct nfq_data* nfad, void*) {
    uint32_t id = packet_id(nfad);

    unsigned char* packet = nullptr;
    int packet_len = nfq_get_payload(nfad, &packet);
    if (packet_len < 0) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    bool drop = should_drop_packet(packet, packet_len);
    return nfq_set_verdict(qh, id, drop ? NF_DROP : NF_ACCEPT, 0, nullptr);
}

void print_final_stats() {
    double avg_lookup_ns = g_stats.lookup_count == 0
        ? 0.0
        : static_cast<double>(g_stats.lookup_ns) / static_cast<double>(g_stats.lookup_count);

    std::printf("\n[stats] packets=%" PRIu64 " http=%" PRIu64 " blocked=%" PRIu64
                " allowed=%" PRIu64 " avg_lookup=%.2f ns current_rss=%ld KB peak_rss=%ld KB\n",
                g_stats.packets,
                g_stats.http_requests,
                g_stats.blocked,
                g_stats.allowed,
                avg_lookup_ns,
                current_rss_kb(),
                peak_rss_kb());
}

} // namespace

int main(int argc, char* argv[]) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    if (argc != 2) {
        usage();
        return EXIT_FAILURE;
    }

    if (!load_sites(argv[1])) {
        return EXIT_FAILURE;
    }

    print_lookup_benchmark("google.com");
    print_lookup_benchmark("example.invalid");

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    struct nfq_handle* handle = nfq_open();
    if (handle == nullptr) {
        std::fprintf(stderr, "nfq_open failed\n");
        return EXIT_FAILURE;
    }

    nfq_unbind_pf(handle, AF_INET);
    if (nfq_bind_pf(handle, AF_INET) < 0) {
        std::fprintf(stderr, "nfq_bind_pf failed\n");
        nfq_close(handle);
        return EXIT_FAILURE;
    }

    struct nfq_q_handle* queue = nfq_create_queue(handle, 0, &on_packet, nullptr);
    if (queue == nullptr) {
        std::fprintf(stderr, "nfq_create_queue failed\n");
        nfq_close(handle);
        return EXIT_FAILURE;
    }

    if (nfq_set_mode(queue, NFQNL_COPY_PACKET, 0xffff) < 0) {
        std::fprintf(stderr, "nfq_set_mode failed\n");
        nfq_destroy_queue(queue);
        nfq_close(handle);
        return EXIT_FAILURE;
    }

    std::printf("[run] queue-num=0. press Ctrl+C to stop.\n");

    int fd = nfq_fd(handle);
    alignas(4096) char buf[65536];

    while (g_running) {
        int rv = recv(fd, buf, sizeof(buf), 0);
        if (rv >= 0) {
            nfq_handle_packet(handle, buf, rv);
            continue;
        }

        if (errno == EINTR) continue;
        if (errno == ENOBUFS) {
            std::fprintf(stderr, "warning: packet loss in nfqueue\n");
            continue;
        }

        std::perror("recv");
        break;
    }

    print_final_stats();

    nfq_destroy_queue(queue);
    nfq_close(handle);
    return EXIT_SUCCESS;
}
