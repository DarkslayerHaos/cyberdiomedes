/**
 * @file session.hpp
 * @brief End-to-end session: ML-KEM-1024, ML-DSA-87 signatures,
 *        HKDF-SHA512 and XChaCha20-Poly1305.
 */
#ifndef DIOMEDES_CLIENT_SESSION_HPP
#define DIOMEDES_CLIENT_SESSION_HPP

#include <cstdint>
#include <string>

#include "identity.hpp"

namespace E2E
{
    using Identity::Bytes;
    using Identity::Key;

    /** What we keep from a chat request we sent. */
    struct Offer
    {
        Key kem{nullptr, &EVP_PKEY_free};
        Bytes message;
    };

    class Session
    {
    public:
        ~Session();
        /** Derives one key per direction from the shared secret. */
        void start(const Bytes &secret, const Bytes &transcript, bool initiator);
        void clear();
        Bytes seal(unsigned char kind, const std::string &text);
        /** @return false if forged, altered, repeated or out of order. */
        bool open(unsigned char kind, const Bytes &data, std::string &text);

    private:
        Bytes send_key_, receive_key_;
        std::uint64_t sent_ = 0, received_ = 0;
    };

    /** Builds a signed chat request. */
    Offer offer(const Key &identity, const Bytes &from, const Bytes &to, const std::string &nick);
    /** Checks that the request was signed by the owner of the ID "from". */
    bool check_offer(const Bytes &message, const Bytes &from, const Bytes &to, std::string &nick);
    /** Answers a verified request and starts the responder session. */
    Bytes accept(const Key &identity, const Bytes &from, const Bytes &to, const Bytes &request, Session &session);
    /** Verifies the answer and starts the initiator session. */
    bool finish(const Offer &offer, const Bytes &from, const Bytes &to, const Bytes &answer, Session &session);
}

#endif
