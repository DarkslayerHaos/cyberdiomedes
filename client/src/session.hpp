/**
 * @file session.hpp
 * @brief End-to-end session: hybrid ML-KEM-1024 + X448, ML-DSA-87 signatures,
 *        HKDF-SHA512 and XChaCha20-Poly1305, with a Double Ratchet:
 *        a new key for every message, and new ML-KEM and X448 keys as the chat goes back and forth.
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

    /** One private key of each kind. Both secrets are always used together. */
    struct Keys
    {
        Key pq{nullptr, &EVP_PKEY_free}; // ML-KEM-1024
        Key ec{nullptr, &EVP_PKEY_free}; // X448
    };

    /** Signed Deny or Cancel, tied to the request or answer it refers to. */
    Bytes proof(const Key &identity, const std::string &label, const Bytes &from, const Bytes &to,
                const Bytes &reference);
    bool check_proof(const Bytes &message, const std::string &label, const Bytes &from, const Bytes &to,
                     const Bytes &reference);

    /** What we keep from a chat request we sent. */
    struct Offer
    {
        Keys kem;
        Bytes message;
    };

    class Session
    {
    public:
        ~Session();
        /**
         * Derives the root key and one chain per direction from the shared secret.
         * The initiator gets the responder's ratchet public key, the responder keeps the private one.
         */
        void start(const Bytes &secret, const Bytes &transcript, bool initiator, Keys own, Bytes peer_public);
        void clear();
        /** True after the first authenticated message from the peer. */
        bool heard() const { return received_ != 0; }
        Bytes seal(unsigned char kind, const std::string &text);
        /** @return false if forged, altered, repeated or out of order. */
        bool open(unsigned char kind, const Bytes &data, std::string &text);

    private:
        Bytes root_, send_chain_, receive_chain_;
        Keys own_;          // our ratchet keys, waiting for the peer to use it
        Bytes peer_public_;                // not empty: it is our turn to ratchet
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
