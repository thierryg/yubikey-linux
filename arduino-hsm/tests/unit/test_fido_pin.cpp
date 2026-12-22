// SPDX-License-Identifier: MIT
// authenticatorClientPIN with PIN/UV auth protocols 1 and 2 (platform side
// implemented independently in test_fido_util.h), pinUvAuthToken
// permissions and RP binding, retries, and authenticatorConfig.
#include <gtest/gtest.h>

#include "ahsm/fido/client_pin.h"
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
using test::view;

class PinTest : public test::FidoFixture, public ::testing::WithParamInterface<int> {
protected:
    uint8_t protocol() const { return static_cast<uint8_t>(GetParam()); }

    CV getInfo() { return ctap(cmd::kGetInfo).body; }

    /** makeCredential authorized by @p p's token (or with a raw param). */
    Made mcWithToken(PinPlatform& p, McOptions o) {
        Bytes cdh = sha256("mc-" + std::to_string(++nonce_));
        o.hasPinUvAuthParam = true;
        o.protocol = p.protocol();
        o.pinUvAuthParam = p.tokenAuth(cdh);
        Made m;
        m.cdh = cdh;
        m.resp = ctap(cmd::kMakeCredential, mcParams(o, cdh));
        m.status = m.resp.status;
        if (m.status == 0) {
            m.authData = m.resp.body.get(2)->bytes;
            EXPECT_TRUE(test::parseAuthData(m.authData, m.auth));
            m.credId = m.auth.credId;
            m.pub = test::publicFromCose(m.auth.coseKey);
        }
        return m;
    }

    CtapResponse gaWithToken(PinPlatform& p, GaOptions g) {
        g.hasPinUvAuthParam = true;
        g.protocol = p.protocol();
        g.pinUvAuthParam = p.tokenAuth(g.cdh);
        return ctap(cmd::kGetAssertion, gaParams(g));
    }

    /** authenticatorConfig call, authorized with @p p's token when @p p is given. */
    uint8_t config(int sub, const CV* params, PinPlatform* p) {
        std::vector<std::pair<CV, CV>> m = {{CV::i(1), CV::i(sub)}};
        Bytes msg(32, 0xFF);
        msg.push_back(0x0D);
        msg.push_back(static_cast<uint8_t>(sub));
        if (params) {
            m.push_back({CV::i(2), *params});
            msg = concat(msg, test::encode(*params));
        }
        if (p) {
            m.push_back({CV::i(3), CV::i(p->protocol())});
            m.push_back({CV::i(4), CV::by(p->tokenAuth(msg))});
        }
        return ctap(cmd::kConfig, CV::object(m)).status;
    }
};

INSTANTIATE_TEST_SUITE_P(Protocols, PinTest, ::testing::Values(1, 2),
                         [](const ::testing::TestParamInfo<int>& i) { return "Protocol" + std::to_string(i.param); });

TEST_P(PinTest, KeyAgreementIsCoseP256) {
    CtapResponse r = ctap(cmd::kClientPin, CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(2)}}));
    ASSERT_EQ(r.status, 0);
    const CV& k = *r.body.get(1);
    EXPECT_EQ(k.get(1)->asInt(), 2);
    EXPECT_EQ(k.get(3)->asInt(), -25);
    EXPECT_EQ(k.get(-1)->asInt(), 1);
    EXPECT_EQ(k.get(-2)->bytes.size(), 32u);
    EXPECT_EQ(k.get(-3)->bytes.size(), 32u);
}

TEST_P(PinTest, SetPinAndRetries) {
    PinPlatform p(this, protocol());
    bool powerCycle = true;
    EXPECT_EQ(p.retries(&powerCycle), kPinMaxRetries);
    EXPECT_FALSE(powerCycle);
    ASSERT_EQ(p.setPin("1234"), 0);
    EXPECT_TRUE(getInfo().get(4)->get("clientPin")->b);
    EXPECT_EQ(p.retries(), kPinMaxRetries);
    EXPECT_EQ(p.setPin("5678"), err::kNotAllowed);
    // Persists across power cycles.
    boot();
    EXPECT_TRUE(getInfo().get(4)->get("clientPin")->b);
    EXPECT_EQ(p.getToken("1234", 0), 0);
}

TEST_P(PinTest, SetPinPolicy) {
    PinPlatform p(this, protocol());
    EXPECT_EQ(p.setPin("123"), err::kPinPolicyViolation);
    EXPECT_EQ(p.setPin("\xc3\xa9\xc3\xa9\xc3\xa9"), err::kPinPolicyViolation);  // 3 code points, 6 bytes.
    EXPECT_EQ(p.setPin(std::string(64, '7')), err::kPinPolicyViolation);        // No terminator: > 63 bytes.
    EXPECT_EQ(p.setPin("\xff\xfe\xfd\xfc"), err::kPinPolicyViolation);           // Not UTF-8.
    EXPECT_EQ(p.setPin("\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9"), 0);                  // 4 code points.
    EXPECT_EQ(p.getToken("\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9", 0), 0);
}

TEST_P(PinTest, LongestPinAccepted) {
    PinPlatform p(this, protocol());
    std::string pin(63, 'x');
    ASSERT_EQ(p.setPin(pin), 0);
    EXPECT_EQ(p.getToken(pin, 0), 0);
}

TEST_P(PinTest, SetPinMalformed) {
    PinPlatform p(this, protocol());
    ASSERT_TRUE(p.agree());
    Bytes enc = p.encrypt(PinPlatform::padPin("1234"));
    Bytes auth = p.authenticate(p.shared(), enc);
    auto call = [&](std::vector<std::pair<CV, CV>> m) { return p.call(CV::object(m)).status; };
    Bytes badAuth = auth;
    badAuth[1] ^= 1;
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(3)}, {CV::i(3), p.platformKey()},
                    {CV::i(4), CV::by(badAuth)}, {CV::i(5), CV::by(enc)}}),
              err::kPinAuthInvalid);
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(3)}, {CV::i(3), p.platformKey()},
                    {CV::i(5), CV::by(enc)}}),
              err::kMissingParameter);
    Bytes shortEnc = p.encrypt(Bytes(32, '1'));
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(3)}, {CV::i(3), p.platformKey()},
                    {CV::i(4), CV::by(p.authenticate(p.shared(), shortEnc))}, {CV::i(5), CV::by(shortEnc)}}),
              err::kInvalidParameter);
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(3)}, {CV::i(3), CV::object({})},
                    {CV::i(4), CV::by(auth)}, {CV::i(5), CV::by(enc)}}),
              err::kInvalidParameter);
    EXPECT_EQ(call({{CV::i(2), CV::i(3)}}), err::kMissingParameter);
    EXPECT_EQ(call({{CV::i(1), CV::i(7)}, {CV::i(2), CV::i(3)}}), err::kInvalidParameter);
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}}), err::kMissingParameter);
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::t("x")}}), err::kCborUnexpectedType);
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(6)}}), err::kInvalidSubcommand);  // UV token.
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(7)}}), err::kInvalidSubcommand);  // UV retries.
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(0x20)}}), err::kInvalidSubcommand);
    EXPECT_EQ(call({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(3)}, {CV::i(3), p.platformKey()},
                    {CV::i(4), CV::t("x")}, {CV::i(5), CV::by(enc)}}),
              err::kCborUnexpectedType);
    // Still not set after all of that.
    EXPECT_FALSE(getInfo().get(4)->get("clientPin")->b);
}

TEST_P(PinTest, GetPinTokenAuthorizesMakeCredentialAndGetAssertion) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", 0), 0);  // Legacy getPinToken: mc + ga.
    McOptions o;
    o.rk = true;
    Made m = mcWithToken(p, o);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(m.auth.flags, flags::kUp | flags::kUv | flags::kAt);

    ASSERT_EQ(p.getToken("1234", 0), 0);
    GaOptions g = gaFor({});
    CtapResponse r = gaWithToken(p, g);
    test::AuthData a;
    checkAssertion(r, m.pub, g.cdh, &a);
    EXPECT_EQ(a.flags, flags::kUp | flags::kUv);
    // With UV the user's names are returned.
    EXPECT_EQ(r.body.get(4)->get("name")->text, "alice");
    EXPECT_EQ(r.body.get(4)->get("displayName")->text, "Alice");
}

TEST_P(PinTest, PinRequiredForDiscoverableOnly) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    McOptions o;
    Made nr = makeCredential(o);  // makeCredUvNotRqd
    ASSERT_EQ(nr.status, 0);
    EXPECT_EQ(nr.auth.flags & flags::kUv, 0);
    o.rk = true;
    EXPECT_EQ(makeCredential(o).status, err::kPuatRequired);
    // getAssertion without a token still works (uv = 0).
    GaOptions g = gaFor({nr.credId});
    checkAssertion(ctap(cmd::kGetAssertion, gaParams(g)), nr.pub, g.cdh);
}

TEST_P(PinTest, ZeroLengthPinUvAuthParamWithPin) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    McOptions o;
    o.hasPinUvAuthParam = true;
    EXPECT_EQ(makeCredential(o).status, err::kPinInvalid);
    env.presence.answers.push_back(Presence::Timeout);
    EXPECT_EQ(makeCredential(o).status, err::kUserActionTimeout);
}

TEST_P(PinTest, WrongPinRetriesAndPowerCycleBlock) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    CtapResponse before = ctap(cmd::kClientPin, CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(2)}}));

    EXPECT_EQ(p.getToken("0000", 0), err::kPinInvalid);
    EXPECT_EQ(p.retries(), 7);
    // A wrong PIN regenerates the key agreement key.
    CtapResponse after = ctap(cmd::kClientPin, CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(2)}}));
    EXPECT_NE(before.body.get(1)->get(-2)->bytes, after.body.get(1)->get(-2)->bytes);

    EXPECT_EQ(p.getToken("0000", 0), err::kPinInvalid);
    EXPECT_EQ(p.getToken("0000", 0), err::kPinAuthBlocked);  // Third in a row.
    bool powerCycle = false;
    EXPECT_EQ(p.retries(&powerCycle), 5);
    EXPECT_TRUE(powerCycle);
    EXPECT_EQ(p.getToken("1234", 0), err::kPinAuthBlocked);  // Even the right PIN, no retry used.
    EXPECT_EQ(p.changePin("1234", "5678"), err::kPinAuthBlocked);
    EXPECT_EQ(p.retries(), 5);

    boot();  // Power cycle.
    EXPECT_EQ(p.retries(&powerCycle), 5);
    EXPECT_FALSE(powerCycle);
    EXPECT_EQ(p.getToken("1234", 0), 0);
    EXPECT_EQ(p.retries(), 8);  // Success restores the counter.
}

TEST_P(PinTest, PinBlockedAfterEightFailures) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    int failures = 0;
    for (int cycle = 0; cycle < 3 && failures < 8; ++cycle) {
        for (int i = 0; i < 3 && failures < 8; ++i) {
            uint8_t st = p.getToken("9999", 0);
            ++failures;
            if (failures == 8) {
                EXPECT_EQ(st, err::kPinBlocked);
            } else if (i == 2) {
                EXPECT_EQ(st, err::kPinAuthBlocked);
            } else {
                EXPECT_EQ(st, err::kPinInvalid);
            }
        }
        boot();
    }
    EXPECT_EQ(p.retries(), 0);
    EXPECT_EQ(p.getToken("1234", 0), err::kPinBlocked);
    EXPECT_EQ(p.changePin("1234", "5678"), err::kPinBlocked);
    // Only a reset recovers.
    ASSERT_EQ(ctap(cmd::kReset).status, 0);
    EXPECT_EQ(p.setPin("4321"), 0);
}

TEST_P(PinTest, ChangePin) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    PinPlatform q(this, protocol());
    EXPECT_EQ(q.changePin("1111", "5678"), err::kPinInvalid);
    EXPECT_EQ(q.retries(), 7);
    EXPECT_EQ(q.changePin("1234", "567"), err::kPinPolicyViolation);
    EXPECT_EQ(q.changePin("1234", "5678"), 0);
    EXPECT_EQ(q.retries(), 8);
    // The old token is invalidated by the change.
    EXPECT_EQ(mcWithToken(p, McOptions()).status, err::kPinAuthInvalid);
    EXPECT_EQ(q.getToken("1234", 0), err::kPinInvalid);
    EXPECT_EQ(q.getToken("5678", 0), 0);
    PinPlatform none(this, protocol());
    ASSERT_EQ(ctap(cmd::kReset).status, 0);
    EXPECT_EQ(none.changePin("5678", "1234"), err::kPinNotSet);
    EXPECT_EQ(none.getToken("5678", 0), err::kPinNotSet);
}

TEST_P(PinTest, ChangePinRejectsBadAuth) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_TRUE(p.agree());
    Bytes newEnc = p.encrypt(PinPlatform::padPin("5678"));
    Bytes hashEnc = p.encrypt(PinPlatform::pinHash("1234"));
    Bytes auth = p.authenticate(p.shared(), newEnc);  // Missing pinHashEnc in the MAC.
    CtapResponse r = p.call(CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(4)}, {CV::i(3), p.platformKey()},
                                        {CV::i(4), CV::by(auth)}, {CV::i(5), CV::by(newEnc)},
                                        {CV::i(6), CV::by(hashEnc)}}));
    EXPECT_EQ(r.status, err::kPinAuthInvalid);
    EXPECT_EQ(p.retries(), 8);  // No retry consumed.
}

TEST_P(PinTest, TokenPermissions) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kGetAssertion), 0);
    EXPECT_EQ(mcWithToken(p, McOptions()).status, err::kPinAuthInvalid);
    ASSERT_EQ(p.getToken("1234", perm::kCredentialManagement), 0);
    EXPECT_EQ(mcWithToken(p, McOptions()).status, err::kPinAuthInvalid);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    Made m = mcWithToken(p, McOptions());
    ASSERT_EQ(m.status, 0);
    // The mc permission is consumed by use.
    EXPECT_EQ(mcWithToken(p, McOptions()).status, err::kPinAuthInvalid);

    EXPECT_EQ(p.getToken("1234", perm::kBioEnrollment), err::kUnauthorizedPermission);
    EXPECT_EQ(p.getToken("1234", 0x40), err::kUnauthorizedPermission);
    ASSERT_TRUE(p.agree());
    CtapResponse r = p.call(CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(9)}, {CV::i(3), p.platformKey()},
                                        {CV::i(6), CV::by(p.encrypt(PinPlatform::pinHash("1234")))},
                                        {CV::i(9), CV::i(0)}}));
    EXPECT_EQ(r.status, err::kInvalidParameter);
    r = p.call(CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(9)}, {CV::i(3), p.platformKey()},
                           {CV::i(6), CV::by(p.encrypt(PinPlatform::pinHash("1234")))}}));
    EXPECT_EQ(r.status, err::kMissingParameter);
    // getPinToken (5) must not carry permissions.
    r = p.call(CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(5)}, {CV::i(3), p.platformKey()},
                           {CV::i(6), CV::by(p.encrypt(PinPlatform::pinHash("1234")))}, {CV::i(9), CV::i(1)}}));
    EXPECT_EQ(r.status, err::kInvalidParameter);
}

TEST_P(PinTest, TokenRpBinding) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential | perm::kGetAssertion, "example.com"), 0);
    McOptions other;
    other.rpId = "other.org";
    EXPECT_EQ(mcWithToken(p, other).status, err::kPinAuthInvalid);
    Made m = mcWithToken(p, McOptions());
    ASSERT_EQ(m.status, 0);

    // A token without rpId binds to the first RP it is used with.
    ASSERT_EQ(p.getToken("1234", perm::kGetAssertion), 0);
    GaOptions g = gaFor({m.credId});
    checkAssertion(gaWithToken(p, g), m.pub, g.cdh);
    ASSERT_EQ(p.getToken("1234", perm::kGetAssertion), 0);
    Made foreign = makeCredential(other);
    ASSERT_EQ(foreign.status, 0);
    // (ga permission is consumed by use, so get a fresh token per assertion.)
    GaOptions g2 = gaFor({foreign.credId}, "other.org");
    checkAssertion(gaWithToken(p, g2), foreign.pub, g2.cdh);
}

TEST_P(PinTest, PinUvAuthParamChecks) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    Bytes cdh = sha256("z");
    McOptions o;
    o.hasPinUvAuthParam = true;
    o.protocol = protocol();
    o.pinUvAuthParam = p.tokenAuth(cdh);
    o.pinUvAuthParam[0] ^= 1;
    EXPECT_EQ(ctap(cmd::kMakeCredential, mcParams(o, cdh)).status, err::kPinAuthInvalid);
    o.pinUvAuthParam = p.tokenAuth(cdh);
    o.pinUvAuthParam.push_back(0);  // Wrong length.
    EXPECT_EQ(ctap(cmd::kMakeCredential, mcParams(o, cdh)).status, err::kPinAuthInvalid);
    o.pinUvAuthParam = p.tokenAuth(cdh);
    o.protocol = 3;
    EXPECT_EQ(ctap(cmd::kMakeCredential, mcParams(o, cdh)).status, err::kInvalidParameter);
    CV params = mcParams(o, cdh);
    params.map.erase(std::remove_if(params.map.begin(), params.map.end(),
                                    [](const std::pair<CV, CV>& kv) { return kv.first.asInt() == 9; }),
                     params.map.end());
    EXPECT_EQ(ctap(cmd::kMakeCredential, params).status, err::kMissingParameter);
    // Correct parameter still accepted after the failures (no retries involved).
    o.protocol = protocol();
    EXPECT_EQ(ctap(cmd::kMakeCredential, mcParams(o, cdh)).status, 0);
}

TEST_P(PinTest, TokenExpires) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    env.clock.advance(kPinTokenLifetimeMs);
    EXPECT_EQ(mcWithToken(p, McOptions()).status, err::kPinAuthInvalid);
}

TEST_P(PinTest, TokenFromOtherProtocolIsAccepted) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    // Use the same token with the other protocol's authenticate().
    PinPlatform other(this, protocol() == 1 ? 2 : 1);
    Bytes cdh = sha256("w");
    McOptions o;
    o.hasPinUvAuthParam = true;
    o.protocol = other.protocol();
    o.pinUvAuthParam = other.authenticate(p.token(), cdh);
    EXPECT_EQ(ctap(cmd::kMakeCredential, mcParams(o, cdh)).status, 0);
}

TEST_P(PinTest, CredProtectRequiredUvWithToken) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    McOptions o;
    o.rk = true;
    o.extensions = {{CV::t("credProtect"), CV::i(3)}};
    Made m = mcWithToken(p, o);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(ctap(cmd::kGetAssertion, gaParams(gaFor({}))).status, err::kNoCredentials);
    ASSERT_EQ(p.getToken("1234", perm::kGetAssertion), 0);
    GaOptions g = gaFor({});
    checkAssertion(gaWithToken(p, g), m.pub, g.cdh);
    // Excluded only when UV proves the user knows about it.
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    McOptions ex;
    ex.exclude = {m.credId};
    EXPECT_EQ(mcWithToken(p, ex).status, err::kCredentialExcluded);
}

TEST_P(PinTest, HmacSecretDiffersWithUv) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    McOptions o;
    o.extensions = {{CV::t("hmac-secret"), CV::boolean(true)}};
    Made m = makeCredential(o);
    ASSERT_EQ(m.status, 0);
    Bytes salt(32, 0x5A);
    auto output = [&](bool uv) {
        PinPlatform hs(this, protocol());
        EXPECT_TRUE(hs.agree());
        Bytes saltEnc = hs.encrypt(salt);
        GaOptions g = gaFor({m.credId});
        g.extensions = {{CV::t("hmac-secret"),
                         CV::object({{CV::i(1), hs.platformKey()},
                                     {CV::i(2), CV::by(saltEnc)},
                                     {CV::i(3), CV::by(hs.authenticate(hs.shared(), saltEnc))},
                                     {CV::i(4), CV::i(protocol())}})}};
        CtapResponse r;
        if (uv) {
            EXPECT_EQ(p.getToken("1234", perm::kGetAssertion), 0);
            r = gaWithToken(p, g);
        } else {
            r = ctap(cmd::kGetAssertion, gaParams(g));
        }
        test::AuthData a;
        checkAssertion(r, m.pub, g.cdh, &a);
        return hs.decrypt(a.extensions.get("hmac-secret")->bytes);
    };
    Bytes noUv = output(false), withUv = output(true);
    EXPECT_EQ(noUv.size(), 32u);
    EXPECT_NE(noUv, withUv);
    EXPECT_EQ(withUv, output(true));
}

// ---- authenticatorConfig ----------------------------------------------------------------

TEST_P(PinTest, ToggleAlwaysUv) {
    EXPECT_EQ(config(2, nullptr, nullptr), 0);  // No PIN yet: no auth needed.
    CV info = getInfo();
    EXPECT_TRUE(info.get(4)->get("alwaysUv")->b);
    for (const auto& v : info.get(1)->arr) EXPECT_NE(v.text, "U2F_V2");
    EXPECT_EQ(makeCredential(McOptions()).status, err::kPuatRequired);
    Bytes r = u2f({0x00, 0x03, 0x00, 0x00});
    EXPECT_EQ(r, (Bytes{0x69, 0x86}));  // U2F disabled.
    // alwaysUv persists and now requires authorization to change.
    boot();
    EXPECT_EQ(config(2, nullptr, nullptr), err::kPuatRequired);
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kMakeCredential), 0);
    EXPECT_EQ(config(2, nullptr, &p), err::kPinAuthInvalid);  // Missing acfg permission.
    ASSERT_EQ(p.getToken("1234", perm::kAuthenticatorConfig), 0);
    EXPECT_EQ(config(2, nullptr, &p), 0);
    EXPECT_FALSE(getInfo().get(4)->get("alwaysUv")->b);
    EXPECT_EQ(makeCredential(McOptions()).status, 0);
}

TEST_P(PinTest, SetMinPinLengthForcesChange) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_EQ(p.getToken("1234", perm::kAuthenticatorConfig), 0);
    CV params = CV::object({{CV::i(1), CV::i(6)}, {CV::i(2), CV::array({CV::t("example.com")})}});
    EXPECT_EQ(config(3, &params, &p), 0);
    CV info = getInfo();
    EXPECT_EQ(info.get(13)->asInt(), 6);
    EXPECT_TRUE(info.get(12)->b);  // Current PIN is too short.
    EXPECT_EQ(p.getToken("1234", 0), err::kPinPolicyViolation);
    EXPECT_EQ(p.changePin("1234", "12345"), err::kPinPolicyViolation);
    EXPECT_EQ(p.changePin("1234", "123456"), 0);
    EXPECT_FALSE(getInfo().get(12)->b);
    ASSERT_EQ(p.getToken("123456", perm::kAuthenticatorConfig | perm::kMakeCredential), 0);

    // Cannot decrease.
    CV lower = CV::object({{CV::i(1), CV::i(5)}});
    EXPECT_EQ(config(3, &lower, &p), err::kPinPolicyViolation);

    // minPinLength extension only for the listed RP.
    McOptions o;
    o.extensions = {{CV::t("minPinLength"), CV::boolean(true)}};
    Made m = mcWithToken(p, o);
    ASSERT_EQ(m.status, 0);
    EXPECT_EQ(m.auth.extensions.get("minPinLength")->asInt(), 6);
    o.rpId = "other.org";
    Made n = makeCredential(o);
    ASSERT_EQ(n.status, 0);
    EXPECT_FALSE(n.auth.hasExtensions);

    // forceChangePin without changing the length.
    ASSERT_EQ(p.getToken("123456", perm::kAuthenticatorConfig), 0);
    CV force = CV::object({{CV::i(3), CV::boolean(true)}});
    EXPECT_EQ(config(3, &force, &p), 0);
    EXPECT_TRUE(getInfo().get(12)->b);
    // Settings persist.
    boot();
    EXPECT_EQ(getInfo().get(13)->asInt(), 6);
    EXPECT_TRUE(getInfo().get(12)->b);
}

TEST_P(PinTest, ConfigErrors) {
    EXPECT_EQ(config(1, nullptr, nullptr), err::kInvalidSubcommand);  // Enterprise attestation.
    EXPECT_EQ(config(9, nullptr, nullptr), err::kInvalidSubcommand);
    EXPECT_EQ(ctap(cmd::kConfig, CV::object({})).status, err::kMissingParameter);
    CV tooMany = CV::object({{CV::i(2), CV::array({CV::t("a"), CV::t("b"), CV::t("c"), CV::t("d"), CV::t("e")})}});
    EXPECT_EQ(config(3, &tooMany, nullptr), err::kInvalidLength);
    CV force = CV::object({{CV::i(3), CV::boolean(true)}});
    EXPECT_EQ(config(3, &force, nullptr), err::kPinNotSet);
    CV tooLong = CV::object({{CV::i(1), CV::i(64)}});
    EXPECT_EQ(config(3, &tooLong, nullptr), err::kPinPolicyViolation);
    CV wrongType = CV::object({{CV::i(1), CV::t("6")}});
    EXPECT_EQ(config(3, &wrongType, nullptr), err::kCborUnexpectedType);
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    EXPECT_EQ(config(2, nullptr, nullptr), err::kPuatRequired);
    ASSERT_EQ(p.getToken("1234", perm::kAuthenticatorConfig), 0);
    CV params = CV::object({{CV::i(1), CV::i(8)}});
    // MAC over different params.
    std::vector<std::pair<CV, CV>> m = {{CV::i(1), CV::i(3)}, {CV::i(2), params}, {CV::i(3), CV::i(protocol())}};
    Bytes msg(32, 0xFF);
    msg.push_back(0x0D);
    msg.push_back(3);
    msg = concat(msg, test::encode(CV::object({{CV::i(1), CV::i(9)}})));
    m.push_back({CV::i(4), CV::by(p.tokenAuth(msg))});
    EXPECT_EQ(ctap(cmd::kConfig, CV::object(m)).status, err::kPinAuthInvalid);
    EXPECT_EQ(getInfo().get(13)->asInt(), 4);
}

TEST_P(PinTest, ClientPinErrorsWhenSeFails) {
    PinPlatform p(this, protocol());
    ASSERT_EQ(p.setPin("1234"), 0);
    ASSERT_TRUE(p.agree());
    env.se.failNext(1);
    CtapResponse r = p.call(CV::object({{CV::i(1), CV::i(protocol())}, {CV::i(2), CV::i(5)}, {CV::i(3), p.platformKey()},
                                        {CV::i(6), CV::by(p.encrypt(PinPlatform::pinHash("1234")))}}));
    EXPECT_NE(r.status, 0);
    EXPECT_EQ(p.retries(), 8);  // A failed ECDH does not burn a retry.
    EXPECT_EQ(p.getToken("1234", 0), 0);
}

TEST(FidoPinUvProtocol, PrimitivesRoundTrip) {
    uint8_t shared[64];
    for (size_t i = 0; i < 64; ++i) shared[i] = static_cast<uint8_t>(i);
    uint8_t iv[16] = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};
    uint8_t pt[32], ct[48], back[48];
    for (size_t i = 0; i < 32; ++i) pt[i] = static_cast<uint8_t>(0xF0 - i);
    for (uint8_t proto : {uint8_t(1), uint8_t(2)}) {
        ByteView sh(shared, pinuv::sharedSize(proto));
        ASSERT_EQ(pinuv::encrypt(proto, sh, iv, pt, 32, ct), Status::Ok);
        size_t n = 0;
        ASSERT_EQ(pinuv::decrypt(proto, sh, ByteView(ct, pinuv::encryptedSize(proto, 32)), back, n), Status::Ok);
        EXPECT_EQ(n, 32u);
        EXPECT_EQ(memcmp(pt, back, 32), 0);
        EXPECT_EQ(pinuv::encrypt(proto, sh, iv, pt, 31, ct), Status::InvalidArgument);
        EXPECT_EQ(pinuv::decrypt(proto, sh, ByteView(ct, 15), back, n), Status::InvalidArgument);
        uint8_t mac[32];
        pinuv::authenticate(proto, sh, ByteView(pt, 32), mac);
        EXPECT_TRUE(pinuv::verify(proto, sh, ByteView(pt, 32), ByteView(mac, pinuv::authSize(proto))));
        EXPECT_FALSE(pinuv::verify(proto, sh, ByteView(pt, 31), ByteView(mac, pinuv::authSize(proto))));
        EXPECT_FALSE(pinuv::verify(proto, sh, ByteView(pt, 32), ByteView(mac, 8)));
    }
    EXPECT_EQ(memcmp(ct, iv, 16), 0);  // Protocol 2 prepends the IV.
    uint8_t out[64];
    uint8_t z[32] = {0};
    EXPECT_EQ(pinuv::kdf(3, ByteView(z, 32), out), Status::InvalidArgument);
    EXPECT_EQ(pinuv::kdf(1, ByteView(z, 31), out), Status::InvalidArgument);
    // Protocol 1 KDF is SHA-256(Z).
    ASSERT_EQ(pinuv::kdf(1, ByteView(z, 32), out), Status::Ok);
    Bytes expect = sha256(Bytes(32, 0));
    EXPECT_EQ(Bytes(out, out + 32), expect);
}

}  // namespace
}  // namespace fido
}  // namespace ahsm
