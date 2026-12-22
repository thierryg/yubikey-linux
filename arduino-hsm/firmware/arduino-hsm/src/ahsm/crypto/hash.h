// SPDX-License-Identifier: MIT
/**
 * @file hash.h
 * @brief Portable SHA-1, SHA-256, SHA-384 and SHA-512 (FIPS 180-4).
 *
 * Software implementations, so that the protocol code hashes identically on
 * the device and on the host. SHA-1 exists only for protocols that mandate
 * it (HMAC-SHA1 in OATH/HOTP and YubiKey challenge-response).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../common/bytes.h"

namespace ahsm {

/** Hash algorithms used by the applets. */
enum class HashAlg : uint8_t { Sha1, Sha256, Sha384, Sha512 };

/** Digest length in bytes (20, 32, 48, 64). */
size_t hashSize(HashAlg a);
/** Block length in bytes (64 or 128). */
size_t hashBlockSize(HashAlg a);

class Sha1 {
public:
    static const size_t kDigestSize = 20;
    static const size_t kBlockSize = 64;
    Sha1();
    ~Sha1();
    void reset();
    void update(ByteView data);
    void finish(uint8_t out[kDigestSize]);
    static void hash(ByteView data, uint8_t out[kDigestSize]);

private:
    void block(const uint8_t* p);
    uint32_t h_[5];
    uint64_t total_;
    uint8_t buf_[kBlockSize];
    size_t used_;
};

class Sha256 {
public:
    static const size_t kDigestSize = 32;
    static const size_t kBlockSize = 64;
    Sha256();
    ~Sha256();
    void reset();
    void update(ByteView data);
    void finish(uint8_t out[kDigestSize]);
    static void hash(ByteView data, uint8_t out[kDigestSize]);

private:
    void block(const uint8_t* p);
    uint32_t h_[8];
    uint64_t total_;
    uint8_t buf_[kBlockSize];
    size_t used_;
};

/** SHA-512 and its truncated variant SHA-384. */
class Sha512 {
public:
    static const size_t kDigestSize = 64;
    static const size_t kBlockSize = 128;
    /** @param sha384 select the SHA-384 initial values and 48-byte output. */
    explicit Sha512(bool sha384 = false);
    ~Sha512();
    void reset();
    void update(ByteView data);
    /** Writes 64 bytes (SHA-512) or 48 bytes (SHA-384). */
    void finish(uint8_t* out);
    static void hash(ByteView data, uint8_t out[kDigestSize]);
    static void hash384(ByteView data, uint8_t out[48]);

private:
    void block(const uint8_t* p);
    bool sha384_;
    uint64_t h_[8];
    uint64_t total_;
    uint8_t buf_[kBlockSize];
    size_t used_;
};

/** One-shot hash with a runtime algorithm; @p out holds hashSize(a). */
void hashOnce(HashAlg a, ByteView data, uint8_t* out);

/** Incremental hash with a runtime algorithm. */
class Hasher {
public:
    explicit Hasher(HashAlg a);
    void update(ByteView data);
    /** Writes hashSize(alg()) bytes. */
    void finish(uint8_t* out);
    HashAlg alg() const { return alg_; }

private:
    HashAlg alg_;
    Sha1 sha1_;
    Sha256 sha256_;
    Sha512 sha512_;
};

}  // namespace ahsm
