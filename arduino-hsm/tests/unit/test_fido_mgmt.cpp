// SPDX-License-Identifier: MIT
// authenticatorCredentialManagement (CTAP 2.1 §6.8) and
// authenticatorLargeBlobs (§6.10).
#include <gtest/gtest.h>

#include "ahsm/fido/fido.h"
#include "fakes.h"
#include "test_fido_util.h"

namespace ahsm {
namespace fido {
namespace {

using test::Bytes;
using test::concat;
using test::CtapResponse;
using test::CV;
using test::PinPlatform;
using test::sha256;

class MgmtTest : public test::FidoFixture {
protected:
    void SetUp() override {
        FidoFixture::SetUp();
        pin.reset(new PinPlatform(this, 2));
        ASSERT_EQ(pin->setPin("1234"), 0);
    }

    Made rk(const Bytes& userId, const std::string& rpId = "example.com", bool lbk = false) {
        EXPECT_EQ(pin->getToken("1234", perm::kMakeCredential), 0);
        McOptions o;
        o.rk = true;
        o.rpId = rpId;
        o.userId = userId;
        o.userName = "user" + std::to_string(userId[0]);
        o.displayName = "User " + std::to_string(userId[0]);
        if (lbk) o.extensions = {{CV::t("largeBlobKey"), CV::boolean(true)}};
        Bytes cdh = sha256("rk" + std::to_string(++nonce_));
        o.hasPinUvAuthParam = true;
        o.pinUvAuthParam = pin->tokenAuth(cdh);
        Made m;
        m.cdh = cdh;
        m.resp = ctap(cmd::kMakeCredential, mcParams(o, cdh));
        m.status = m.resp.status;
        EXPECT_EQ(m.status, 0);
        if (m.status == 0) {
            m.authData = m.resp.body.get(2)->bytes;
            EXPECT_TRUE(test::parseAuthData(m.authData, m.auth));
            m.credId = m.auth.credId;
            m.pub = test::publicFromCose(m.auth.coseKey);
        }
        return m;
    }

    /** credentialManagement with the current token (cm permission). */
    CtapResponse cm(int sub, const CV* params = nullptr, bool auth = true, uint8_t command = cmd::kCredentialManagement) {
        std::vector<std::pair<CV, CV>> m = {{CV::i(1), CV::i(sub)}};
        Bytes msg = {static_cast<uint8_t>(sub)};
        if (params) {
            m.push_back({CV::i(2), *params});
            msg = concat(msg, test::encode(*params));
        }
        if (auth) {
            m.push_back({CV::i(3), CV::i(2)});
            m.push_back({CV::i(4), CV::by(pin->tokenAuth(msg))});
        }
        return ctap(command, CV::object(m));
    }

    void cmToken(const std::string& rpId = "") {
        ASSERT_EQ(pin->getToken("1234", perm::kCredentialManagement, rpId), 0);
    }

    static CV rpParam(const std::string& rpId) { return CV::object({{CV::i(1), CV::by(sha256(rpId))}}); }
    static CV credParam(const Bytes& id) { return CV::object({{CV::i(2), descriptor(id)}}); }

    std::unique_ptr<PinPlatform> pin;
};

TEST_F(MgmtTest, Metadata) {
    cmToken();
    CtapResponse r = cm(1);
    ASSERT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(1)->asInt(), 0);
    EXPECT_EQ(r.body.get(2)->asInt(), kMaxResidentCredentials);
    rk({1});
    rk({2});
    rk({3}, "other.org");
    cmToken();
    r = cm(1);
    EXPECT_EQ(r.body.get(1)->asInt(), 3);
    EXPECT_EQ(r.body.get(2)->asInt(), kMaxResidentCredentials - 3);
    // The 2.1-PRE command code works too.
    r = cm(1, nullptr, true, cmd::kCredentialManagementPreview);
    EXPECT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(1)->asInt(), 3);
}

TEST_F(MgmtTest, EnumerateRelyingParties) {
    cmToken();
    EXPECT_EQ(cm(2).status, err::kNoCredentials);
    rk({1});
    rk({2});
    rk({3}, "other.org");
    cmToken();
    CtapResponse r = cm(2);
    ASSERT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(5)->asInt(), 2);
    std::vector<std::string> ids = {r.body.get(3)->get("id")->text};
    EXPECT_EQ(r.body.get(4)->bytes, sha256(ids[0]));
    r = cm(3, nullptr, false);
    ASSERT_EQ(r.status, 0);
    EXPECT_FALSE(r.body.has(5));
    ids.push_back(r.body.get(3)->get("id")->text);
    EXPECT_EQ(r.body.get(4)->bytes, sha256(ids[1]));
    std::sort(ids.begin(), ids.end());
    EXPECT_EQ(ids, (std::vector<std::string>{"example.com", "other.org"}));
    EXPECT_EQ(cm(3, nullptr, false).status, err::kNotAllowed);
}

TEST_F(MgmtTest, EnumerateCredentials) {
    Made a = rk({1});
    Made b = rk({2}, "example.com", true);
    rk({3}, "other.org");
    cmToken();
    CV p = rpParam("example.com");
    CtapResponse r = cm(4, &p);
    ASSERT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(9)->asInt(), 2);
    std::vector<CtapResponse> all = {r};
    r = cm(5, nullptr, false);
    ASSERT_EQ(r.status, 0);
    EXPECT_FALSE(r.body.has(9));
    all.push_back(r);
    EXPECT_EQ(cm(5, nullptr, false).status, err::kNotAllowed);

    int seen = 0;
    for (const auto& c : all) {
        Bytes id = c.body.get(7)->get("id")->bytes;
        const Made& m = id == a.credId ? a : b;
        ASSERT_TRUE(id == a.credId || id == b.credId);
        ++seen;
        EXPECT_EQ(c.body.get(6)->get("id")->bytes, m.auth.credId == a.credId ? Bytes{1} : Bytes{2});
        EXPECT_TRUE(c.body.get(6)->has("name"));
        EXPECT_TRUE(c.body.get(6)->has("displayName"));
        PublicKey pub = test::publicFromCose(*c.body.get(8));
        EXPECT_EQ(Bytes(pub.key, pub.key + pub.keyLen), Bytes(m.pub.key, m.pub.key + m.pub.keyLen));
        EXPECT_EQ(c.body.get(10)->asInt(), 1);
        if (id == b.credId) {
            EXPECT_EQ(c.body.get(11)->bytes, b.resp.body.get(5)->bytes);
        } else {
            EXPECT_FALSE(c.body.has(11));
        }
    }
    EXPECT_EQ(seen, 2);

    cmToken();
    CV none = rpParam("nobody.net");
    EXPECT_EQ(cm(4, &none).status, err::kNoCredentials);
    CV bad = CV::object({{CV::i(1), CV::by(Bytes(31, 0))}});
    EXPECT_EQ(cm(4, &bad).status, err::kInvalidParameter);
    CV missing = CV::object({});
    EXPECT_EQ(cm(4, &missing).status, err::kMissingParameter);
    EXPECT_EQ(cm(4).status, err::kMissingParameter);
}

TEST_F(MgmtTest, DeleteCredential) {
    Made a = rk({1});
    Made b = rk({2});
    cmToken();
    CV p = credParam(a.credId);
    ASSERT_EQ(cm(6, &p).status, 0);
    EXPECT_EQ(cm(1).body.get(1)->asInt(), 1);
    EXPECT_EQ(cm(6, &p).status, err::kNoCredentials);
    GaOptions g = gaFor({});
    CtapResponse r = ctap(cmd::kGetAssertion, gaParams(g));
    checkAssertion(r, b.pub, g.cdh);
    EXPECT_FALSE(r.body.has(5));
    g = gaFor({a.credId});
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(g)).status, err::kNoCredentials);
    EXPECT_EQ(cm(1).body.get(2)->asInt(), kMaxResidentCredentials - 1);
    CV junk = CV::object({{CV::i(2), CV::object({{CV::t("id"), CV::by({1})}, {CV::t("type"), CV::t("x")}})}});
    EXPECT_EQ(cm(6, &junk).status, err::kNoCredentials);
    CV empty = CV::object({});
    EXPECT_EQ(cm(6, &empty).status, err::kMissingParameter);
}

TEST_F(MgmtTest, UpdateUserInformation) {
    Made a = rk({7});
    cmToken();
    CV p = CV::object({{CV::i(2), descriptor(a.credId)},
                       {CV::i(3), CV::object({{CV::t("id"), CV::by({7})}, {CV::t("name"), CV::t("renamed")}})}});
    ASSERT_EQ(cm(7, &p).status, 0);
    CV rp = rpParam("example.com");
    CtapResponse r = cm(4, &rp);
    ASSERT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(6)->get("name")->text, "renamed");
    EXPECT_FALSE(r.body.get(6)->has("displayName"));  // Absent field = removed.

    CV wrongUser = CV::object({{CV::i(2), descriptor(a.credId)},
                               {CV::i(3), CV::object({{CV::t("id"), CV::by({8})}, {CV::t("name"), CV::t("x")}})}});
    EXPECT_EQ(cm(7, &wrongUser).status, err::kInvalidParameter);
    CV noUser = CV::object({{CV::i(2), descriptor(a.credId)}});
    EXPECT_EQ(cm(7, &noUser).status, err::kMissingParameter);
}

TEST_F(MgmtTest, Authorization) {
    rk({1});
    rk({2}, "other.org");
    EXPECT_EQ(cm(1, nullptr, false).status, err::kPuatRequired);
    ASSERT_EQ(pin->getToken("1234", perm::kMakeCredential | perm::kGetAssertion), 0);
    EXPECT_EQ(cm(1).status, err::kPinAuthInvalid);  // No cm permission.
    cmToken();
    CtapResponse wrong = ctap(cmd::kCredentialManagement,
                              CV::object({{CV::i(1), CV::i(1)}, {CV::i(3), CV::i(2)}, {CV::i(4), CV::by(Bytes(32, 0))}}));
    EXPECT_EQ(wrong.status, err::kPinAuthInvalid);

    // An RP-bound cm token only manages that RP.
    cmToken("example.com");
    EXPECT_EQ(cm(1).status, err::kPinAuthInvalid);
    EXPECT_EQ(cm(2).status, err::kPinAuthInvalid);
    CV other = rpParam("other.org");
    EXPECT_EQ(cm(4, &other).status, err::kPinAuthInvalid);
    CV mine = rpParam("example.com");
    CtapResponse r = cm(4, &mine);
    ASSERT_EQ(r.status, 0);
    Bytes otherId;
    {
        cmToken();
        CtapResponse o = cm(4, &other);
        otherId = o.body.get(7)->get("id")->bytes;
    }
    cmToken("example.com");
    CV del = credParam(otherId);
    EXPECT_EQ(cm(6, &del).status, err::kPinAuthInvalid);

    EXPECT_EQ(cm(9).status, err::kInvalidSubcommand);
    EXPECT_EQ(cm(0).status, err::kInvalidSubcommand);
    EXPECT_EQ(ctap(cmd::kCredentialManagement, CV::object({})).status, err::kMissingParameter);
}

TEST_F(MgmtTest, NextWithoutBeginOrAfterInterruption) {
    rk({1});
    rk({2});
    EXPECT_EQ(cm(3, nullptr, false).status, err::kNotAllowed);
    EXPECT_EQ(cm(5, nullptr, false).status, err::kNotAllowed);
    cmToken();
    CV p = rpParam("example.com");
    ASSERT_EQ(cm(4, &p).status, 0);
    ctap(cmd::kGetInfo);
    EXPECT_EQ(cm(5, nullptr, false).status, err::kNotAllowed);
}

// ---- Large blobs ------------------------------------------------------------------------------

class LargeBlobTest : public test::FidoFixture {
protected:
    static Bytes serialize(const Bytes& cborArray) {
        Bytes h = sha256(cborArray);
        return concat(cborArray, Bytes(h.begin(), h.begin() + 16));
    }
    CtapResponse get(int64_t count, int64_t offset) {
        return ctap(cmd::kLargeBlobs, CV::object({{CV::i(1), CV::i(count)}, {CV::i(3), CV::i(offset)}}));
    }
    uint8_t set(const Bytes& fragment, size_t offset, int64_t length = -1, PinPlatform* p = nullptr) {
        std::vector<std::pair<CV, CV>> m = {{CV::i(2), CV::by(fragment)}, {CV::i(3), CV::i(static_cast<int64_t>(offset))}};
        if (length >= 0) m.push_back({CV::i(4), CV::i(length)});
        if (p) {
            Bytes msg(32, 0xFF);
            msg.push_back(0x0C);
            msg.push_back(0x00);
            for (int i = 0; i < 4; ++i) msg.push_back(static_cast<uint8_t>(offset >> (8 * i)));
            msg = concat(msg, sha256(fragment));
            m.push_back({CV::i(5), CV::by(p->tokenAuth(msg))});
            m.push_back({CV::i(6), CV::i(p->protocol())});
        }
        return ctap(cmd::kLargeBlobs, CV::object(m)).status;
    }
    Bytes readAll() {
        CtapResponse r = get(static_cast<int64_t>(kMaxLargeBlobArray), 0);
        EXPECT_EQ(r.status, 0);
        return r.body.get(1)->bytes;
    }
};

TEST_F(LargeBlobTest, InitialArrayIsEmpty) {
    Bytes blob = readAll();
    EXPECT_EQ(blob, serialize(Bytes{0x80}));
    EXPECT_EQ(test::toHex(blob), "8076be8b528d0075f7aae98d6fa57a6d3c");
}

TEST_F(LargeBlobTest, WriteInOneAndManyFragments) {
    Bytes array = test::encode(CV::array({CV::object({{CV::i(1), CV::by(Bytes(40, 1))}, {CV::i(2), CV::i(0)},
                                                      {CV::i(3), CV::i(40)}})}));
    Bytes data = serialize(array);
    ASSERT_EQ(set(data, 0, static_cast<int64_t>(data.size())), 0);
    EXPECT_EQ(readAll(), data);

    Bytes big = serialize(test::encode(CV::array({CV::by(Bytes(900, 0xAB))})));
    ASSERT_LE(big.size(), kMaxLargeBlobArray);
    size_t off = 0;
    while (off < big.size()) {
        size_t n = std::min<size_t>(300, big.size() - off);
        Bytes frag(big.begin() + static_cast<long>(off), big.begin() + static_cast<long>(off + n));
        ASSERT_EQ(set(frag, off, off == 0 ? static_cast<int64_t>(big.size()) : -1), 0) << off;
        if (off + n < big.size()) {
            EXPECT_EQ(readAll(), data);  // Not committed until complete.
        }
        off += n;
    }
    EXPECT_EQ(readAll(), big);
    // Partial reads.
    CtapResponse r = get(10, 5);
    ASSERT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(1)->bytes, Bytes(big.begin() + 5, big.begin() + 15));
    r = get(100, static_cast<int64_t>(big.size()));
    EXPECT_TRUE(r.body.get(1)->bytes.empty());
    // Persists across a power cycle.
    boot();
    EXPECT_EQ(readAll(), big);
}

TEST_F(LargeBlobTest, WriteErrors) {
    Bytes data = serialize(test::encode(CV::array({CV::i(1)})));
    EXPECT_EQ(set(data, 0, static_cast<int64_t>(kMaxLargeBlobArray + 1)), err::kLargeBlobStorageFull);
    EXPECT_EQ(set(data, 0), err::kInvalidParameter);           // Length missing.
    EXPECT_EQ(set(Bytes(5, 0), 0, 10), err::kInvalidParameter);  // Below the minimum (17).
    EXPECT_EQ(set(data, 5), err::kInvalidSeq);                 // No write in progress.
    ASSERT_EQ(set(Bytes(data.begin(), data.begin() + 4), 0, static_cast<int64_t>(data.size())), 0);
    EXPECT_EQ(set(Bytes(data.begin() + 4, data.end()), 3), err::kInvalidSeq);
    EXPECT_EQ(set(Bytes(data.begin() + 4, data.end()), 4, 9), err::kInvalidParameter);
    Bytes tooMuch(data.begin() + 4, data.end());
    tooMuch.push_back(0);
    EXPECT_EQ(set(tooMuch, 4), err::kInvalidParameter);

    Bytes corrupt = data;
    corrupt.back() ^= 1;
    EXPECT_EQ(set(corrupt, 0, static_cast<int64_t>(corrupt.size())), err::kIntegrityFailure);
    EXPECT_EQ(readAll(), serialize(Bytes{0x80}));
    EXPECT_EQ(set(Bytes(kMaxMessageSize - 63, 0), 0, 1024), err::kInvalidLength);
}

TEST_F(LargeBlobTest, ReadErrors) {
    EXPECT_EQ(ctap(cmd::kLargeBlobs, CV::object({{CV::i(1), CV::i(10)}})).status, err::kMissingParameter);
    EXPECT_EQ(ctap(cmd::kLargeBlobs, CV::object({{CV::i(3), CV::i(0)}})).status, err::kInvalidParameter);
    EXPECT_EQ(ctap(cmd::kLargeBlobs, CV::object({{CV::i(1), CV::i(10)}, {CV::i(2), CV::by({1})}, {CV::i(3), CV::i(0)}}))
                  .status,
              err::kInvalidParameter);
    EXPECT_EQ(ctap(cmd::kLargeBlobs, CV::object({{CV::i(1), CV::i(10)}, {CV::i(3), CV::i(0)}, {CV::i(4), CV::i(5)}}))
                  .status,
              err::kInvalidParameter);
    EXPECT_EQ(get(static_cast<int64_t>(kMaxMessageSize), 0).status, err::kInvalidLength);
    EXPECT_EQ(get(10, 18).status, err::kInvalidParameter);
    EXPECT_EQ(get(10, -1).status, err::kInvalidParameter);
    EXPECT_EQ(ctap(cmd::kLargeBlobs, CV::object({{CV::i(1), CV::t("x")}, {CV::i(3), CV::i(0)}})).status,
              err::kCborUnexpectedType);
}

TEST_F(LargeBlobTest, WriteNeedsLbwTokenWhenPinIsSet) {
    PinPlatform p(this, 1);
    ASSERT_EQ(p.setPin("1234"), 0);
    Bytes data = serialize(test::encode(CV::array({CV::i(2)})));
    EXPECT_EQ(set(data, 0, static_cast<int64_t>(data.size())), err::kPuatRequired);
    ASSERT_EQ(p.getToken("1234", perm::kGetAssertion), 0);
    EXPECT_EQ(set(data, 0, static_cast<int64_t>(data.size()), &p), err::kPinAuthInvalid);
    ASSERT_EQ(p.getToken("1234", perm::kLargeBlobWrite | perm::kMakeCredential), 0);
    // lbw survives the makeCredential that consumes mc.
    McOptions o;
    Bytes cdh = sha256("lb");
    o.hasPinUvAuthParam = true;
    o.protocol = 1;
    o.pinUvAuthParam = p.tokenAuth(cdh);
    ASSERT_EQ(ctap(cmd::kMakeCredential, mcParams(o, cdh)).status, 0);
    EXPECT_EQ(set(data, 0, static_cast<int64_t>(data.size()), &p), 0);
    EXPECT_EQ(readAll(), data);
    // Reading never needs a token.
    EXPECT_EQ(get(5, 0).status, 0);
    // Reset restores the empty array.
    ASSERT_EQ(ctap(cmd::kReset).status, 0);
    EXPECT_EQ(readAll(), serialize(Bytes{0x80}));
}

}  // namespace
}  // namespace fido
}  // namespace ahsm
