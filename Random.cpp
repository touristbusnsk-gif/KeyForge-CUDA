#include <cstdint>
#include <cstring>
#include <cerrno>
#include <ctime>
#include <random>
#include <thread>
#ifdef __linux__
#include <sys/random.h>
#include <fcntl.h>
#include <unistd.h>
#endif
#include "Random.h"

namespace {

inline uint32_t rotl32(uint32_t v, int c) {
    return (v << c) | (v >> (32 - c));
}

#define CHACHA_QR(a, b, c, d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

void fill_os_entropy(void* dst, size_t len) {
    uint8_t* ptr = static_cast<uint8_t*>(dst);
    size_t rem = len;

#ifdef __linux__
    while (rem > 0) {
        ssize_t n = getrandom(ptr, rem, 0);
        if (n > 0) {
            ptr += n;
            rem -= static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }

    if (rem > 0) {
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd >= 0) {
            while (rem > 0) {
                ssize_t n = read(fd, ptr, rem);
                if (n > 0) {
                    ptr += n;
                    rem -= static_cast<size_t>(n);
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
            close(fd);
        }
    }
#endif

    if (rem > 0) {
        std::random_device rd;
        uint64_t mix = static_cast<uint64_t>(std::time(nullptr)) ^
                       static_cast<uint64_t>(std::hash<std::thread::id>{}(std::this_thread::get_id()));
        while (rem > 0) {
            uint32_t val = rd() ^ static_cast<uint32_t>(mix);
            mix = mix * 6364136223846793005ULL + 1442695040888963407ULL;
            size_t take = rem < sizeof(val) ? rem : sizeof(val);
            std::memcpy(ptr, &val, take);
            ptr += take;
            rem -= take;
        }
    }
}

struct ChaCha20State {
    uint32_t state[16];
    uint32_t buf[16];
    int idx = 16;
    uint32_t blocks_generated = 0;
    bool initialized = false;

    void reseed(uint64_t extra_mix = 0) {
        uint32_t seed_words[11]; // 8 words (256-bit key) + 3 words (96-bit nonce)
        fill_os_entropy(seed_words, sizeof(seed_words));

        if (extra_mix != 0) {
            seed_words[0] ^= static_cast<uint32_t>(extra_mix & 0xFFFFFFFFULL);
            seed_words[1] ^= static_cast<uint32_t>(extra_mix >> 32);
        }

        // RFC 8439 "expand 32-byte k"
        state[0]  = 0x61707865U;
        state[1]  = 0x3320646eU;
        state[2]  = 0x79622d32U;
        state[3]  = 0x6b206574U;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = seed_words[i];
        }
        state[12] = 0; // 32-bit block counter
        state[13] = seed_words[8];
        state[14] = seed_words[9];
        state[15] = seed_words[10];

        idx = 16;
        blocks_generated = 0;
        initialized = true;
    }

    void generate_block() {
        if (!initialized || blocks_generated >= 65536U) {
            reseed();
        }

        uint32_t x[16];
        std::memcpy(x, state, sizeof(x));

        for (int i = 0; i < 10; i++) {
            // Column rounds
            CHACHA_QR(x[0], x[4], x[8],  x[12]);
            CHACHA_QR(x[1], x[5], x[9],  x[13]);
            CHACHA_QR(x[2], x[6], x[10], x[14]);
            CHACHA_QR(x[3], x[7], x[11], x[15]);
            // Diagonal rounds
            CHACHA_QR(x[0], x[5], x[10], x[15]);
            CHACHA_QR(x[1], x[6], x[11], x[12]);
            CHACHA_QR(x[2], x[7], x[8],  x[13]);
            CHACHA_QR(x[3], x[4], x[9],  x[14]);
        }

        for (int i = 0; i < 16; i++) {
            buf[i] = x[i] + state[i];
        }

        state[12]++;
        blocks_generated++;
        idx = 0;
    }

    inline uint32_t next32() {
        if (idx >= 16) {
            generate_block();
        }
        return buf[idx++];
    }
};

thread_local ChaCha20State tls_rng;

} // namespace

void rreseed() {
    tls_rng.reseed();
}

void rseed(unsigned long seed) {
    tls_rng.reseed(static_cast<uint64_t>(seed));
}

unsigned long rndl() {
    return static_cast<unsigned long>(tls_rng.next32());
}

double rnd() {
    uint32_t a = tls_rng.next32() >> 5;
    uint32_t b = tls_rng.next32() >> 6;
    return (static_cast<double>(a) * 67108864.0 + static_cast<double>(b)) / 9007199254740992.0;
}
