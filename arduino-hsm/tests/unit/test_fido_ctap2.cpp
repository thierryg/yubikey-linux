// SPDX-License-Identifier: MIT
// CTAP 2.1 authenticator API: getInfo, makeCredential, getAssertion,
// getNextAssertion, extensions, reset, selection, error paths.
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
using test::sha256;
using test::view;

class Ctap2Test : public test::FidoFixture {
protected:
    CV getInfo() {
        CtapResponse r = ctap(cmd::kGetInfo);
        EXPECT_EQ(r.status, 0);
        return r.body;
    }
    static bool contains(const CV& arr, const std::string& s) {
        for (const auto& e : arr.arr)
            if (e.text == s) return true;
        return false;
    }
    Made makeRk(const Bytes& userId, const std::string& rpId = "example.com", const std::string& name = "alice") {
        McOptions o;
        o.rk = true;
        o.rpId = rpId;
        o.userId = userId;
        o.userName = name;
        return makeCredential(o);
    }
    /** hmac-secret request map for @p salts (32 or 64 bytes). */
    static CV hmacSecretInput(test::PinPlatform& p, const Bytes& salts) {
        Bytes saltEnc = p.encrypt(salts);
        return CV::object({{CV::i(1), p.platformKey()},
                           {CV::i(2), CV::by(saltEnc)},
                           {CV::i(3), CV::by(p.authenticate(p.shared(), saltEnc))},
                           {CV::i(4), CV::i(p.protocol())}});
    }
};

// ---- getInfo -------------------------------------------------------------------

TEST_F(Ctap2Test, GetInfoContent) {
    CV info = getInfo();
    ASSERT_TRUE(info.has(1));
    EXPECT_TRUE(contains(*info.get(1), "U2F_V2"));
    EXPECT_TRUE(contains(*info.get(1), "FIDO_2_0"));
    EXPECT_TRUE(contains(*info.get(1), "FIDO_2_1"));
    for (const char* e : {"credBlob", "credProtect", "hmac-secret", "largeBlobKey", "minPinLength"}) {
        EXPECT_TRUE(contains(*info.get(2), e)) << e;
    }
    EXPECT_EQ(info.get(3)->bytes, Bytes(kAaguid, kAaguid + 16));
    const CV& opt = *info.get(4);
    EXPECT_TRUE(opt.get("rk")->b);
    EXPECT_TRUE(opt.get("up")->b);
    EXPECT_FALSE(opt.get("plat")->b);
    EXPECT_FALSE(opt.get("clientPin")->b);
    EXPECT_TRUE(opt.get("credMgmt")->b);
    EXPECT_TRUE(opt.get("largeBlobs")->b);
    EXPECT_TRUE(opt.get("pinUvAuthToken")->b);
    EXPECT_TRUE(opt.get("makeCredUvNotRqd")->b);
    EXPECT_TRUE(opt.get("authnrCfg")->b);
    EXPECT_TRUE(opt.get("setMinPINLength")->b);
    EXPECT_FALSE(opt.get("alwaysUv")->b);
    EXPECT_FALSE(opt.has("uv"));  // No built-in user verification.
    EXPECT_FALSE(opt.has("ep"));  // No enterprise attestation.
    EXPECT_FALSE(opt.has("bioEnroll"));
    EXPECT_EQ(info.get(5)->asInt(), static_cast<int64_t>(kMaxMessageSize));
    ASSERT_EQ(info.get(6)->arr.size(), 2u);
    EXPECT_EQ(info.get(6)->arr[0].asInt(), 2);
    EXPECT_EQ(info.get(6)->arr[1].asInt(), 1);
    EXPECT_EQ(info.get(7)->asInt(), kMaxCredentialCountInList);
    EXPECT_EQ(info.get(8)->asInt(), kMaxCredentialIdLength);
    EXPECT_EQ(info.get(9)->arr[0].text, "usb");
    ASSERT_EQ(info.get(10)->arr.size(), 2u);
    EXPECT_EQ(info.get(10)->arr[0].get("alg")->asInt(), -7);
    EXPECT_EQ(info.get(10)->arr[1].get("alg")->asInt(), -8);
    EXPECT_EQ(info.get(10)->arr[1].get("type")->text, "public-key");
    EXPECT_EQ(info.get(11)->asInt(), static_cast<int64_t>(kMaxLargeBlobArray));
    EXPECT_FALSE(info.get(12)->b);
    EXPECT_EQ(info.get(13)->asInt(), 4);
    EXPECT_EQ(info.get(14)->asInt(), (kFirmwareMajor << 16) | (kFirmwareMinor << 8) | kFirmwarePatch);
    EXPECT_EQ(info.get(15)->asInt(), kMaxCredBlobLength);
    EXPECT_EQ(info.get(16)->asInt(), kMaxMinPinLengthRpIds);
    EXPECT_EQ(info.get(20)->asInt(), kMaxResidentCredentials);
}

TEST_F(Ctap2Test, GetInfoTracksPinAndResidentCount) {
    test::PinPlatform p(this, 2);
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    McOptions o;
    o.rk = true;
    o.hasPinUvAuthParam = true;
    Bytes cdh = sha256("x");
    o.pinUvAuthParam = p.tokenAuth(cdh);
    CtapResponse r = ctap(cmd::kMakeCredential, mcParams(o, cdh));
    ASSERT_EQ(r.status, 0);
    CV info = getInfo();
    EXPECT_TRUE(info.get(4)->get("clientPin")->b);
    EXPECT_EQ(info.get(20)->asInt(), kMaxResidentCredentials - 1);
}

// ---- makeCredential / getAssertion -------------------------------------------------------

TEST_F(Ctap2Test, MakeCredentialEs256AndAssert) {
    McOptions o;
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(m.auth.rpIdHash, sha256(std::string("example.com")));
    EXPECT_EQ(m.auth.flags, flags::kUp | flags::kAt);
    EXPECT_EQ(m.auth.aaguid, Bytes(kAaguid, kAaguid + 16));
    EXPECT_EQ(m.credId.size(), credid::kMinSize);
    EXPECT_EQ(m.auth.coseKey.get(1)->asInt(), 2);
    EXPECT_EQ(m.auth.coseKey.get(3)->asInt(), -7);
    EXPECT_EQ(m.auth.coseKey.get(-1)->asInt(), 1);
    EXPECT_EQ(m.resp.body.get(3)->get("alg")->asInt(), -7);
    EXPECT_FALSE(m.resp.body.has(5));

    GaOptions g = gaFor({m.credId});
    CtapResponse r = ctap(cmd::kGetAssertion, gaParams(g));
    test::AuthData a;
    checkAssertion(r, m.pub, g.cdh, &a);
    EXPECT_EQ(a.flags, flags::kUp);
    EXPECT_GT(a.counter, m.auth.counter);
    EXPECT_EQ(r.body.get(1)->get("id")->bytes, m.credId);
    EXPECT_EQ(r.body.get(1)->get("type")->text, "public-key");
    EXPECT_FALSE(r.body.has(4));  // No user for non-discoverable credentials.
    EXPECT_FALSE(r.body.has(5));
}

TEST_F(Ctap2Test, MakeCredentialEdDsaAndAssert) {
    McOptions o;
    o.algs = {-8};
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(m.pub.type, KeyType::Ed25519);
    EXPECT_EQ(m.auth.coseKey.get(1)->asInt(), 1);
    EXPECT_EQ(m.auth.coseKey.get(3)->asInt(), -8);
    EXPECT_EQ(m.auth.coseKey.get(-1)->asInt(), 6);
    EXPECT_FALSE(m.auth.coseKey.has(-3));
    EXPECT_EQ(m.resp.body.get(3)->get("alg")->asInt(), -8);
    GaOptions g = gaFor({m.credId});
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh);
}

TEST_F(Ctap2Test, ResidentEdDsaCredential) {
    McOptions o;
    o.algs = {-8};
    o.rk = true;
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    GaOptions g = gaFor({});
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh);
}

TEST_F(Ctap2Test, AlgorithmSelectionFollowsPlatformOrder) {
    McOptions o;
    o.algs = {-257, -8, -7};  // RS256 unsupported, then EdDSA preferred.
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(m.pub.type, KeyType::Ed25519);
    o.algs = {-257, -35};
    EXPECT_EQ(makeCredential(o).status, err::kUnsupportedAlgorithm);
    o.algs = {};
    EXPECT_EQ(makeCredential(o).status, err::kUnsupportedAlgorithm);
}

TEST_F(Ctap2Test, NonPublicKeyAlgorithmTypesAreSkipped) {
    Bytes cdh = sha256("x");
    CV params = CV::object({{CV::i(1), CV::by(cdh)},
                            {CV::i(2), rp("example.com")},
                            {CV::i(3), user({1})},
                            {CV::i(4), CV::array({CV::object({{CV::t("alg"), CV::i(-7)}, {CV::t("type"), CV::t("other")}}),
                                                  CV::object({{CV::t("alg"), CV::i(-8)},
                                                              {CV::t("type"), CV::t("public-key")}})})}});
    CtapResponse r = ctap(cmd::kMakeCredential, params);
    ASSERT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(3)->get("alg")->asInt(), -8);
}

TEST_F(Ctap2Test, MakeCredentialParameterErrors) {
    Bytes cdh = sha256("x");
    CV good = mcParams(McOptions(), cdh);
    for (int64_t missing = 1; missing <= 4; ++missing) {
        CV p = good;
        p.map.erase(std::remove_if(p.map.begin(), p.map.end(),
                                   [&](const std::pair<CV, CV>& kv) { return kv.first.asInt() == missing; }),
                    p.map.end());
        EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kMissingParameter) << missing;
    }
    auto replace = [&](int64_t key, const CV& v) {
        CV p = good;
        for (auto& kv : p.map)
            if (kv.first.asInt() == key) kv.second = v;
        return ctap(cmd::kMakeCredential, p).status;
    };
    EXPECT_EQ(replace(1, CV::t("not bytes")), err::kCborUnexpectedType);
    EXPECT_EQ(replace(1, CV::by(Bytes(31, 0))), err::kInvalidParameter);
    EXPECT_EQ(replace(2, CV::i(1)), err::kCborUnexpectedType);
    EXPECT_EQ(replace(2, CV::object({{CV::t("name"), CV::t("x")}})), err::kMissingParameter);
    EXPECT_EQ(replace(2, CV::object({{CV::t("id"), CV::by({1})}})), err::kCborUnexpectedType);
    EXPECT_EQ(replace(3, CV::array({})), err::kCborUnexpectedType);
    EXPECT_EQ(replace(3, CV::object({{CV::t("id"), CV::t("text")}})), err::kCborUnexpectedType);
    EXPECT_EQ(replace(3, user(Bytes(65, 1))), err::kInvalidLength);
    EXPECT_EQ(replace(3, CV::object({{CV::t("id"), CV::by({1})}, {CV::t("name"), CV::i(3)}})),
              err::kCborUnexpectedType);
    EXPECT_EQ(replace(4, CV::object({})), err::kCborUnexpectedType);
    EXPECT_EQ(replace(4, CV::array({CV::i(-7)})), err::kCborUnexpectedType);
    EXPECT_EQ(replace(4, CV::array({CV::object({{CV::t("alg"), CV::i(-7)}})})), err::kMissingParameter);
    EXPECT_EQ(replace(4, CV::array({CV::object({{CV::t("alg"), CV::t("x")}, {CV::t("type"), CV::t("public-key")}})})),
              err::kCborUnexpectedType);

    CV p = good;
    p.map.push_back({CV::i(7), CV::object({{CV::t("up"), CV::boolean(false)}})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kInvalidOption);
    p = good;
    p.map.push_back({CV::i(7), CV::object({{CV::t("uv"), CV::boolean(true)}})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kInvalidOption);
    p = good;
    p.map.push_back({CV::i(7), CV::object({{CV::t("rk"), CV::i(1)}})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kCborUnexpectedType);
    p = good;
    p.map.push_back({CV::i(7), CV::object({{CV::t("futureOption"), CV::i(1)}})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, 0);  // Unknown options are ignored.
    p = good;
    p.map.push_back({CV::i(10), CV::i(1)});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kInvalidParameter);  // enterpriseAttestation.
    p = good;
    p.map.push_back({CV::i(99), CV::t("ignored")});
    p.map.push_back({CV::t("textKey"), CV::i(1)});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, 0);  // Unknown keys are ignored.
    p = good;
    p.map.push_back({CV::i(6), CV::array({})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kCborUnexpectedType);
}

TEST_F(Ctap2Test, RequestFramingErrors) {
    EXPECT_EQ(ctapRaw(Bytes{}).status, err::kInvalidLength);
    EXPECT_EQ(ctapRaw(Bytes{0x55}).status, err::kInvalidCommand);
    EXPECT_EQ(ctapRaw(Bytes{0x03}).status, err::kInvalidCommand);
    EXPECT_EQ(ctapRaw(Bytes{cmd::kMakeCredential}).status, err::kMissingParameter);
    EXPECT_EQ(ctapRaw(Bytes{cmd::kMakeCredential, 0x81, 0x01}).status, err::kCborUnexpectedType);
    EXPECT_EQ(ctapRaw(Bytes{cmd::kMakeCredential, 0xA1, 0x01}).status, err::kInvalidCbor);
    EXPECT_EQ(ctapRaw(Bytes{cmd::kMakeCredential, 0xA0, 0x00}).status, err::kInvalidCbor);  // Trailing byte.
    EXPECT_EQ(ctapRaw(Bytes{cmd::kGetAssertion, 0xBF, 0xFF}).status, err::kInvalidCbor);
    // Duplicate keys.
    Bytes dup = {cmd::kGetAssertion, 0xA2, 0x01, 0x61, 'a', 0x01, 0x61, 'b'};
    EXPECT_EQ(ctapRaw(dup).status, err::kInvalidCbor);
    // Deep nesting.
    Bytes deep = {cmd::kGetAssertion, 0xA1, 0x04};
    for (int i = 0; i < 20; ++i) deep.push_back(0x81);
    deep.push_back(0x01);
    EXPECT_EQ(ctapRaw(deep).status, err::kInvalidCbor);
}

TEST_F(Ctap2Test, ExcludeList) {
    McOptions o;
    Made first = makeCredential(o);
    ASSERT_EQ(first.status, 0);
    McOptions other;
    other.rpId = "other.org";
    Made foreign = makeCredential(other);
    ASSERT_EQ(foreign.status, 0);

    o.exclude = {Bytes(81, 0x42), foreign.credId};  // Unknown and other RP: not excluded.
    EXPECT_EQ(makeCredential(o).status, 0);
    int calls = env.presence.calls;
    o.exclude = {Bytes(81, 0x42), first.credId};
    EXPECT_EQ(makeCredential(o).status, err::kCredentialExcluded);
    EXPECT_EQ(env.presence.calls, calls + 1);  // Touch collected before answering.
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(makeCredential(o).status, err::kKeepaliveCancel);

    // Non public-key descriptors are ignored; malformed ones are errors.
    Bytes cdh = sha256("y");
    CV p = mcParams(McOptions(), cdh);
    p.map.push_back({CV::i(5), CV::array({CV::object({{CV::t("id"), CV::by(first.credId)}, {CV::t("type"), CV::t("x")}})})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, 0);
    p = mcParams(McOptions(), cdh);
    p.map.push_back({CV::i(5), CV::array({CV::object({{CV::t("type"), CV::t("public-key")}})})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kMissingParameter);
    p = mcParams(McOptions(), cdh);
    p.map.push_back({CV::i(5), CV::object({})});
    EXPECT_EQ(ctap(cmd::kMakeCredential, p).status, err::kCborUnexpectedType);
}

TEST_F(Ctap2Test, AllowListSelection) {
    McOptions o;
    Made a = makeCredential(o);
    ASSERT_EQ(a.status, 0);
    Made b = makeCredential(o);
    ASSERT_EQ(b.status, 0);

    GaOptions g = gaFor({Bytes(81, 1), b.credId, a.credId});
    CtapResponse r = ctap(cmd::kGetAssertion, gaParams(g));
    checkAssertion(r, b.pub, g.cdh);  // First valid entry wins.
    EXPECT_EQ(r.body.get(1)->get("id")->bytes, b.credId);

    g = gaFor({a.credId}, "other.org");
    int calls = env.presence.calls;
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(g)).status, err::kNoCredentials);
    EXPECT_EQ(env.presence.calls, calls + 1);  // Touch before "no credentials".

    g = gaFor({Bytes(10, 1), Bytes(300, 2)});
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(g)).status, err::kNoCredentials);
}

TEST_F(Ctap2Test, SilentAssertionWithUpFalse) {
    McOptions o;
    Made m = makeCredential(o);
    int calls = env.presence.calls;
    GaOptions g = gaFor({m.credId});
    g.hasUp = true;
    g.up = false;
    test::AuthData a;
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh, &a);
    EXPECT_EQ(a.flags & flags::kUp, 0);
    EXPECT_EQ(env.presence.calls, calls);
    g = gaFor({Bytes(81, 3)});
    g.hasUp = true;
    g.up = false;
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(g)).status, err::kNoCredentials);
    EXPECT_EQ(env.presence.calls, calls);  // Probing without touch (ssh, pam_u2f).
}

TEST_F(Ctap2Test, GetAssertionParameterErrors) {
    GaOptions g = gaFor({});
    CV p = gaParams(g);
    EXPECT_EQ(ctap(cmd::kGetAssertion, CV::object({{CV::i(1), CV::t("example.com")}})).status, err::kMissingParameter);
    EXPECT_EQ(ctap(cmd::kGetAssertion, CV::object({{CV::i(2), CV::by(g.cdh)}})).status, err::kMissingParameter);
    EXPECT_EQ(ctap(cmd::kGetAssertion, CV::object({{CV::i(1), CV::by({1})}, {CV::i(2), CV::by(g.cdh)}})).status,
              err::kCborUnexpectedType);
    EXPECT_EQ(ctap(cmd::kGetAssertion, CV::object({{CV::i(1), CV::t("a")}, {CV::i(2), CV::by({1})}})).status,
              err::kInvalidParameter);
    CV q = p;
    q.map.push_back({CV::i(5), CV::object({{CV::t("rk"), CV::boolean(true)}})});
    EXPECT_EQ(ctap(cmd::kGetAssertion, q).status, err::kUnsupportedOption);
    q = p;
    q.map.push_back({CV::i(5), CV::object({{CV::t("uv"), CV::boolean(true)}})});
    EXPECT_EQ(ctap(cmd::kGetAssertion, q).status, err::kInvalidOption);
    q = p;
    q.map.push_back({CV::i(3), CV::object({})});
    EXPECT_EQ(ctap(cmd::kGetAssertion, q).status, err::kCborUnexpectedType);
    q = p;
    q.map.push_back({CV::i(4), CV::object({{CV::t("largeBlobKey"), CV::boolean(false)}})});
    EXPECT_EQ(ctap(cmd::kGetAssertion, q).status, err::kInvalidOption);
    q = p;
    q.map.push_back({CV::i(6), CV::by(Bytes(16, 0))});
    q.map.push_back({CV::i(7), CV::i(1)});
    EXPECT_EQ(ctap(cmd::kGetAssertion, q).status, err::kPinNotSet);
}

TEST_F(Ctap2Test, ResidentCredentialWithUserHandle) {
    Made m = makeRk({0xAA, 0xBB}, "example.com", "alice");
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(m.credId.size(), credid::kMinSize);
    GaOptions g = gaFor({});
    CtapResponse r = ctap(cmd::kGetAssertion, gaParams(g));
    checkAssertion(r, m.pub, g.cdh);
    EXPECT_EQ(r.body.get(1)->get("id")->bytes, m.credId);
    ASSERT_TRUE(r.body.has(4));
    EXPECT_EQ(r.body.get(4)->get("id")->bytes, (Bytes{0xAA, 0xBB}));
    EXPECT_FALSE(r.body.get(4)->has("name"));  // No user verification: no PII.
    EXPECT_FALSE(r.body.has(5));

    // Same credential through the allowList returns the user handle too.
    g = gaFor({m.credId});
    r = ctap(cmd::kGetAssertion, gaParams(g));
    checkAssertion(r, m.pub, g.cdh);
    EXPECT_EQ(r.body.get(4)->get("id")->bytes, (Bytes{0xAA, 0xBB}));

    // Survives a power cycle.
    boot();
    g = gaFor({});
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh);
}

TEST_F(Ctap2Test, SameUserOverwritesResidentCredential) {
    Made a = makeRk({1}, "example.com", "first");
    Made b = makeRk({1}, "example.com", "second");
    ASSERT_EQ(b.status, 0);
    EXPECT_EQ(getInfo().get(20)->asInt(), kMaxResidentCredentials - 1);
    GaOptions g = gaFor({});
    CtapResponse r = ctap(cmd::kGetAssertion, gaParams(g));
    checkAssertion(r, b.pub, g.cdh);
    EXPECT_FALSE(r.body.has(5));
    g = gaFor({a.credId});
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(g)).status, err::kNoCredentials);  // Old ID gone.
}

TEST_F(Ctap2Test, GetNextAssertionOrdering) {
    Made u1 = makeRk({1}), u2 = makeRk({2}), u3 = makeRk({3});
    makeRk({4}, "other.org");
    GaOptions g = gaFor({});
    CtapResponse r = ctap(cmd::kGetAssertion, gaParams(g));
    checkAssertion(r, u3.pub, g.cdh);  // Newest first.
    EXPECT_EQ(r.body.get(5)->asInt(), 3);
    EXPECT_EQ(r.body.get(4)->get("id")->bytes, Bytes{3});

    r = ctap(cmd::kGetNextAssertion);
    checkAssertion(r, u2.pub, g.cdh);
    EXPECT_FALSE(r.body.has(5));
    EXPECT_EQ(r.body.get(4)->get("id")->bytes, Bytes{2});
    r = ctap(cmd::kGetNextAssertion);
    checkAssertion(r, u1.pub, g.cdh);
    EXPECT_EQ(ctap(cmd::kGetNextAssertion).status, err::kNotAllowed);

    // Expiry and interruption.
    ctap(cmd::kGetAssertion, gaParams(gaFor({})));
    env.clock.advance(kNextAssertionTimeoutMs);
    EXPECT_EQ(ctap(cmd::kGetNextAssertion).status, err::kNotAllowed);
    ctap(cmd::kGetAssertion, gaParams(gaFor({})));
    getInfo();
    EXPECT_EQ(ctap(cmd::kGetNextAssertion).status, err::kNotAllowed);
    EXPECT_EQ(ctap(cmd::kGetNextAssertion).status, err::kNotAllowed);
}

TEST_F(Ctap2Test, UserPresenceDenied) {
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(makeCredential(McOptions()).status, err::kUserActionTimeout);
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(makeCredential(McOptions()).status, err::kKeepaliveCancel);
    Made m = makeCredential(McOptions());
    ASSERT_EQ(m.status, 0);
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({m.credId}))).status, err::kUserActionTimeout);
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({m.credId}))).status, err::kKeepaliveCancel);
    // Observer cancel (CTAPHID_CANCEL path).
    observer.cancel = true;
    EXPECT_EQ(makeCredential(McOptions()).status, err::kKeepaliveCancel);
    observer.cancel = false;
    // A denied resident creation leaves no slot behind.
    env.presence.answers.push_back(Presence::Timeout);
    McOptions o;
    o.rk = true;
    EXPECT_EQ(makeCredential(o).status, err::kUserActionTimeout);
    EXPECT_EQ(getInfo().get(20)->asInt(), kMaxResidentCredentials);
}

TEST_F(Ctap2Test, SignatureCounterIsMonotonicAcrossReboots) {
    Made m = makeCredential(McOptions());
    uint32_t last = m.auth.counter;
    for (int i = 0; i < 3; ++i) {
        boot();
        GaOptions g = gaFor({m.credId});
        test::AuthData a;
        checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh, &a);
        EXPECT_GT(a.counter, last);
        last = a.counter;
    }
}

TEST_F(Ctap2Test, ResidentStorageFull) {
    for (uint8_t i = 0; i < kMaxResidentCredentials; ++i) {
        ASSERT_EQ(makeRk({i}).status, 0) << int(i);
    }
    EXPECT_EQ(getInfo().get(20)->asInt(), 0);
    EXPECT_EQ(makeRk({0xFF}).status, err::kKeyStoreFull);
    EXPECT_EQ(makeRk({5}).status, 0);  // Overwriting an existing user still works.
    EXPECT_EQ(makeCredential(McOptions()).status, 0);  // Non-discoverable unaffected.
}

TEST_F(Ctap2Test, StorageWriteFailureRollsBack) {
    env.storage.failPutAfter(1);
    McOptions o;
    o.rk = true;
    EXPECT_EQ(makeCredential(o).status, err::kOther);
    EXPECT_EQ(getInfo().get(20)->asInt(), kMaxResidentCredentials);
    EXPECT_FALSE(env.se.exists(CredentialStore::residentObject(0)));
    EXPECT_EQ(makeCredential(o).status, 0);
}

TEST_F(Ctap2Test, SecureElementFaults) {
    for (int skip = 0; skip < 6; ++skip) {
        // Fail the n-th SE operation of a makeCredential, at varying depths.
        env.se.failNext(1);
        McOptions o;
        o.rk = (skip % 2) == 1;
        o.userId = {static_cast<uint8_t>(skip)};
        uint8_t st = makeCredential(o).status;
        EXPECT_TRUE(st == err::kOther || st == err::kKeyStoreFull) << int(st);
    }
    Made m = makeCredential(McOptions());
    ASSERT_EQ(m.status, 0);
    env.se.failNext(1);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({m.credId}))).status, err::kOther);
    GaOptions g = gaFor({m.credId});
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh);
}

// ---- Extensions -------------------------------------------------------------------------

TEST_F(Ctap2Test, CredProtectLevels) {
    McOptions o;
    o.rk = true;
    o.userId = {1};
    o.extensions = {{CV::t("credProtect"), CV::i(2)}};
    Made l2 = makeCredential(o);
    ASSERT_EQ(l2.status, 0);
    ASSERT_TRUE(l2.auth.hasExtensions);
    EXPECT_EQ(l2.auth.extensions.get("credProtect")->asInt(), 2);
    EXPECT_NE(l2.auth.flags & flags::kEd, 0);

    // Level 2: not discoverable without UV, usable with the credential ID.
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({}))).status, err::kNoCredentials);
    GaOptions g = gaFor({l2.credId});
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), l2.pub, g.cdh);

    // Level 3: needs UV even with the ID.
    o.userId = {2};
    o.extensions = {{CV::t("credProtect"), CV::i(3)}};
    Made l3 = makeCredential(o);
    ASSERT_EQ(l3.status, 0);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({l3.credId}))).status, err::kNoCredentials);
    McOptions nr;
    nr.extensions = {{CV::t("credProtect"), CV::i(3)}};
    Made l3nr = makeCredential(nr);
    ASSERT_EQ(l3nr.status, 0);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({l3nr.credId}))).status, err::kNoCredentials);
    // ... and an excludeList entry with level 3 is invisible without UV.
    nr.exclude = {l3nr.credId};
    EXPECT_EQ(makeCredential(nr).status, 0);

    // Level 1 (explicit) and invalid values.
    o.userId = {3};
    o.extensions = {{CV::t("credProtect"), CV::i(1)}};
    Made l1 = makeCredential(o);
    ASSERT_EQ(l1.status, 0);
    EXPECT_EQ(l1.auth.extensions.get("credProtect")->asInt(), 1);
    o.extensions = {{CV::t("credProtect"), CV::i(4)}};
    EXPECT_EQ(makeCredential(o).status, err::kInvalidParameter);
    o.extensions = {{CV::t("credProtect"), CV::t("high")}};
    EXPECT_EQ(makeCredential(o).status, err::kCborUnexpectedType);
}

TEST_F(Ctap2Test, CredBlob) {
    Bytes blob(32);
    for (size_t i = 0; i < blob.size(); ++i) blob[i] = static_cast<uint8_t>(i + 1);
    for (bool rk : {false, true}) {
        McOptions o;
        o.rk = rk;
        o.extensions = {{CV::t("credBlob"), CV::by(blob)}};
        Made m = makeCredential(o);
        ASSERT_EQ(m.status, 0);
        EXPECT_TRUE(m.auth.extensions.get("credBlob")->b);
        if (!rk) {
            EXPECT_EQ(m.credId.size(), credid::kMaxSize);
        }
        GaOptions g = gaFor({m.credId});
        g.extensions = {{CV::t("credBlob"), CV::boolean(true)}};
        test::AuthData a;
        checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh, &a);
        ASSERT_TRUE(a.hasExtensions);
        EXPECT_EQ(a.extensions.get("credBlob")->bytes, blob) << rk;
    }
    McOptions o;
    o.extensions = {{CV::t("credBlob"), CV::by(Bytes(33, 1))}};
    Made big = makeCredential(o);
    ASSERT_EQ(big.status, 0);
    EXPECT_FALSE(big.auth.extensions.get("credBlob")->b);
    GaOptions g = gaFor({big.credId});
    g.extensions = {{CV::t("credBlob"), CV::boolean(true)}};
    test::AuthData a;
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), big.pub, g.cdh, &a);
    EXPECT_TRUE(a.extensions.get("credBlob")->bytes.empty());
}

TEST_F(Ctap2Test, HmacSecretBothProtocols) {
    McOptions o;
    o.extensions = {{CV::t("hmac-secret"), CV::boolean(true)}};
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    EXPECT_TRUE(m.auth.extensions.get("hmac-secret")->b);
    Made other = makeCredential(o);

    Bytes salt1(32, 0x11), salt2(32, 0x22);
    Bytes out1ByProtocol[3];
    for (uint8_t protocol : {uint8_t(1), uint8_t(2)}) {
        test::PinPlatform p(this, protocol);
        ASSERT_TRUE(p.agree());
        GaOptions g = gaFor({m.credId});
        g.extensions = {{CV::t("hmac-secret"), hmacSecretInput(p, concat(salt1, salt2))}};
        test::AuthData a;
        checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh, &a);
        ASSERT_TRUE(a.hasExtensions);
        Bytes enc = a.extensions.get("hmac-secret")->bytes;
        EXPECT_EQ(enc.size(), protocol == 1 ? 64u : 80u);
        Bytes out = p.decrypt(enc);
        ASSERT_EQ(out.size(), 64u);
        EXPECT_NE(Bytes(out.begin(), out.begin() + 32), Bytes(out.begin() + 32, out.end()));
        out1ByProtocol[protocol] = Bytes(out.begin(), out.begin() + 32);

        // One salt only, same value: same output (deterministic per credential).
        g = gaFor({m.credId});
        g.extensions = {{CV::t("hmac-secret"), hmacSecretInput(p, salt1)}};
        checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), m.pub, g.cdh, &a);
        Bytes single = p.decrypt(a.extensions.get("hmac-secret")->bytes);
        EXPECT_EQ(single, out1ByProtocol[protocol]);

        // Another credential gives another secret.
        g = gaFor({other.credId});
        g.extensions = {{CV::t("hmac-secret"), hmacSecretInput(p, salt1)}};
        checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), other.pub, g.cdh, &a);
        EXPECT_NE(p.decrypt(a.extensions.get("hmac-secret")->bytes), out1ByProtocol[protocol]);
    }
    // The secret does not depend on the transport protocol.
    EXPECT_EQ(out1ByProtocol[1], out1ByProtocol[2]);
}

TEST_F(Ctap2Test, HmacSecretErrors) {
    McOptions o;
    o.extensions = {{CV::t("hmac-secret"), CV::boolean(true)}};
    Made m = makeCredential(o);
    test::PinPlatform p(this, 2);
    ASSERT_TRUE(p.agree());
    Bytes salt(32, 0x33);
    Bytes saltEnc = p.encrypt(salt);
    auto run = [&](const CV& input) {
        GaOptions g = gaFor({m.credId});
        g.extensions = {{CV::t("hmac-secret"), input}};
        return ctap(cmd::kGetAssertion, gaParams(g)).status;
    };
    Bytes badAuth = p.authenticate(p.shared(), saltEnc);
    badAuth[0] ^= 1;
    EXPECT_EQ(run(CV::object({{CV::i(1), p.platformKey()}, {CV::i(2), CV::by(saltEnc)}, {CV::i(3), CV::by(badAuth)},
                              {CV::i(4), CV::i(2)}})),
              err::kPinAuthInvalid);
    EXPECT_EQ(run(CV::object({{CV::i(1), p.platformKey()}, {CV::i(2), CV::by(saltEnc)}})), err::kMissingParameter);
    Bytes shortEnc = p.encrypt(Bytes(16, 1));
    EXPECT_EQ(run(CV::object({{CV::i(1), p.platformKey()},
                              {CV::i(2), CV::by(shortEnc)},
                              {CV::i(3), CV::by(p.authenticate(p.shared(), shortEnc))},
                              {CV::i(4), CV::i(2)}})),
              err::kInvalidLength);
    EXPECT_EQ(run(CV::object({{CV::i(1), CV::object({{CV::i(1), CV::i(2)}})},
                              {CV::i(2), CV::by(saltEnc)},
                              {CV::i(3), CV::by(p.authenticate(p.shared(), saltEnc))},
                              {CV::i(4), CV::i(2)}})),
              err::kInvalidParameter);
    EXPECT_EQ(run(CV::object({{CV::i(1), p.platformKey()},
                              {CV::i(2), CV::by(saltEnc)},
                              {CV::i(3), CV::by(p.authenticate(p.shared(), saltEnc))},
                              {CV::i(4), CV::i(3)}})),
              err::kInvalidParameter);
    EXPECT_EQ(run(CV::t("x")), err::kCborUnexpectedType);
    // Point not on the curve.
    CV badKey = p.platformKey();
    for (auto& kv : badKey.map)
        if (kv.first.asInt() == -3) kv.second.bytes[5] ^= 0x40;
    EXPECT_EQ(run(CV::object({{CV::i(1), badKey},
                              {CV::i(2), CV::by(saltEnc)},
                              {CV::i(3), CV::by(p.authenticate(p.shared(), saltEnc))},
                              {CV::i(4), CV::i(2)}})),
              err::kInvalidParameter);
}

TEST_F(Ctap2Test, LargeBlobKey) {
    McOptions o;
    o.rk = true;
    o.extensions = {{CV::t("largeBlobKey"), CV::boolean(true)}};
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    ASSERT_TRUE(m.resp.body.has(5));
    Bytes key = m.resp.body.get(5)->bytes;
    EXPECT_EQ(key.size(), 32u);

    GaOptions g = gaFor({});
    g.extensions = {{CV::t("largeBlobKey"), CV::boolean(true)}};
    CtapResponse r = ctap(cmd::kGetAssertion, gaParams(g));
    checkAssertion(r, m.pub, g.cdh);
    EXPECT_EQ(r.body.get(7)->bytes, key);
    g = gaFor({});
    r = ctap(cmd::kGetAssertion, gaParams(g));
    EXPECT_FALSE(r.body.has(7));  // Only on request.

    McOptions nr;
    nr.extensions = {{CV::t("largeBlobKey"), CV::boolean(true)}};
    EXPECT_EQ(makeCredential(nr).status, err::kInvalidOption);
    o.extensions = {{CV::t("largeBlobKey"), CV::boolean(false)}};
    EXPECT_EQ(makeCredential(o).status, err::kInvalidOption);
}

TEST_F(Ctap2Test, LongUserFieldsAreTruncated) {
    McOptions o;
    o.rk = true;
    o.userName = std::string(70, 'n');
    o.displayName = std::string(63, 'd') + "\xc3\xa9";  // 65 bytes: cut before the 2-byte character.
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    test::PinPlatform p(this, 2);
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kCredentialManagement), 0);
    Bytes params = test::encode(CV::object({{CV::i(1), CV::by(sha256(std::string("example.com")))}}));
    CtapResponse r = ctap(cmd::kCredentialManagement,
                          CV::object({{CV::i(1), CV::i(4)},
                                      {CV::i(2), CV::object({{CV::i(1), CV::by(sha256(std::string("example.com")))}})},
                                      {CV::i(3), CV::i(2)},
                                      {CV::i(4), CV::by(p.tokenAuth(concat(Bytes{4}, params)))}}));
    ASSERT_EQ(r.status, 0);
    EXPECT_EQ(r.body.get(6)->get("name")->text, std::string(64, 'n'));
    EXPECT_EQ(r.body.get(6)->get("displayName")->text, std::string(63, 'd'));
}

// ---- reset / selection ---------------------------------------------------------------------

TEST_F(Ctap2Test, ResetWipesEverything) {
    Made nr = makeCredential(McOptions());
    Made rk = makeRk({1});
    test::PinPlatform p(this, 2);
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(ctap(cmd::kReset).status, 0);
    CV info = getInfo();
    EXPECT_FALSE(info.get(4)->get("clientPin")->b);
    EXPECT_EQ(info.get(20)->asInt(), kMaxResidentCredentials);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({nr.credId}))).status, err::kNoCredentials);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({}))).status, err::kNoCredentials);
    EXPECT_FALSE(env.se.exists(CredentialStore::residentObject(0)));
    // The device keeps working after a reset.
    Made again = makeCredential(McOptions());
    ASSERT_EQ(again.status, 0);
    EXPECT_NE(again.credId, nr.credId);
}

TEST_F(Ctap2Test, ResetWindowAndTouch) {
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(ctap(cmd::kReset).status, err::kUserActionTimeout);
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(ctap(cmd::kReset).status, err::kKeepaliveCancel);
    env.clock.advance(kResetWindowMs);
    int calls = env.presence.calls;
    EXPECT_EQ(ctap(cmd::kReset).status, err::kNotAllowed);
    EXPECT_EQ(env.presence.calls, calls);  // Refused before asking for a touch.
    boot();  // Power cycle re-opens the window.
    EXPECT_EQ(ctap(cmd::kReset).status, 0);
}

TEST_F(Ctap2Test, Selection) {
    EXPECT_EQ(ctap(cmd::kSelection).status, 0);
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(ctap(cmd::kSelection).status, err::kUserActionTimeout);
    env.presence.answers.push_back(Presence::Cancelled);
    EXPECT_EQ(ctap(cmd::kSelection).status, err::kKeepaliveCancel);
}

TEST_F(Ctap2Test, ZeroLengthPinUvAuthParamWithoutPin) {
    McOptions o;
    o.hasPinUvAuthParam = true;
    o.pinUvAuthParam = {};
    int calls = env.presence.calls;
    EXPECT_EQ(makeCredential(o).status, err::kPinNotSet);
    EXPECT_EQ(env.presence.calls, calls + 1);
    GaOptions g = gaFor({});
    g.hasPinUvAuthParam = true;
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(g)).status, err::kPinNotSet);
}

TEST_F(Ctap2Test, LargeResponseFitsMessageBuffer) {
    // 5 ext outputs + long user: still well under the 7609-byte buffer.
    McOptions o;
    o.rk = true;
    o.userId = Bytes(64, 9);
    o.extensions = {{CV::t("credBlob"), CV::by(Bytes(32, 1))},
                    {CV::t("credProtect"), CV::i(1)},
                    {CV::t("hmac-secret"), CV::boolean(true)},
                    {CV::t("largeBlobKey"), CV::boolean(true)},
                    {CV::t("minPinLength"), CV::boolean(true)}};
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(m.auth.extensions.map.size(), 3u);  // minPinLength only for allowed RPs.
    // Response buffer too small for the transport: reported as an error, not truncated.
    Bytes req = {cmd::kGetInfo};
    uint8_t small[16];
    size_t n = fido->handleCbor(view(req), small, sizeof small, observer);
    EXPECT_EQ(n, 1u);
    EXPECT_EQ(small[0], err::kOther);
}

}  // namespace
}  // namespace fido
}  // namespace ahsm
