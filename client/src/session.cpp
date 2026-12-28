#include "session.hpp"

#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <sodium.h>

namespace
{
    using E2E::Bytes;
    using E2E::Key;
    using KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

    constexpr const char *KEM = "ML-KEM-1024";
    constexpr std::size_t KEM_PUBLIC = 1568;
    constexpr std::size_t KEM_CIPHERTEXT = 1568;
    constexpr std::size_t SECRET = 32;
    constexpr std::size_t COUNTER = 8;
    constexpr std::size_t TAG = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    // Both handshake messages start with: identity public key | KEM data.
    constexpr std::size_t SIGNED_OFFSET = Protocol::PUBLIC_KEY_SIZE + KEM_PUBLIC;

    void append(Bytes &to, const Bytes &more) { to.insert(to.end(), more.begin(), more.end()); }

    Bytes hash(const Bytes &data)
    {
        Bytes out(crypto_hash_sha512_BYTES);
        crypto_hash_sha512(out.data(), data.data(), data.size());
        return out;
    }

    /** label | sender | recipient | [hash of the request] | body */
    Bytes signed_data(const std::string &label, const Bytes &from, const Bytes &to,
                      const Bytes &request, const Bytes &body)
    {
        Bytes data(label.begin(), label.end());
        append(data, from);
        append(data, to);
        if (!request.empty())
            append(data, hash(request));
        append(data, body);
        return data;
    }

    /** Verifies the ID binding and the signature at the end of the message. */
    bool authentic(const std::string &label, const Bytes &message, const Bytes &from,
                   const Bytes &to, const Bytes &request)
    {
        if (message.size() < SIGNED_OFFSET + Protocol::SIGNATURE_SIZE)
            return false;
        const Bytes public_key(message.begin(), message.begin() + Protocol::PUBLIC_KEY_SIZE);
        if (Identity::make_id(public_key) != from)
            return false;
        const Bytes body(message.begin(), message.end() - Protocol::SIGNATURE_SIZE);
        return Identity::verify(Identity::from_public(public_key.data(), public_key.size()),
                                signed_data(label, from, to, request, body),
                                message.data() + body.size(), Protocol::SIGNATURE_SIZE);
    }

    Bytes derive(const Bytes &secret, const Bytes &salt, std::string info)
    {
        std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), &EVP_KDF_free);
        std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> context(EVP_KDF_CTX_new(kdf.get()), &EVP_KDF_CTX_free);
        char digest[] = "SHA512";
        const OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, const_cast<unsigned char *>(secret.data()), secret.size()),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<unsigned char *>(salt.data()), salt.size()),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info.data(), info.size()),
            OSSL_PARAM_construct_end()};
        Bytes key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
        if (!context || EVP_KDF_derive(context.get(), key.data(), key.size(), params) != 1)
            throw std::runtime_error("HKDF failed");
        return key;
    }

    void make_nonce(unsigned char *nonce, const unsigned char *counter)
    {
        // Unique per message: each direction of each chat has its own key.
        std::fill(nonce, nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, 0);
        std::copy(counter, counter + COUNTER, nonce);
    }
}

namespace E2E
{
    Session::~Session() { clear(); }

    void Session::clear()
    {
        sodium_memzero(send_key_.data(), send_key_.size());
        sodium_memzero(receive_key_.data(), receive_key_.size());
        send_key_.clear();
        receive_key_.clear();
        sent_ = received_ = 0;
    }

    void Session::start(const Bytes &secret, const Bytes &transcript, bool initiator)
    {
        clear();
        const Bytes salt = hash(transcript);
        const Bytes forward = derive(secret, salt, "CyberDiomedes-v1 initiator");
        const Bytes backward = derive(secret, salt, "CyberDiomedes-v1 responder");
        send_key_ = initiator ? forward : backward;
        receive_key_ = initiator ? backward : forward;
    }

    Bytes Session::seal(unsigned char kind, const std::string &text)
    {
        if (send_key_.empty())
            throw std::runtime_error("no secure session");
        Bytes out(COUNTER + text.size() + TAG);
        for (std::size_t i = 0; i < COUNTER; ++i)
            out[i] = static_cast<unsigned char>(sent_ >> (8 * i));
        ++sent_;
        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        make_nonce(nonce, out.data());
        crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + COUNTER, nullptr,
                                                   reinterpret_cast<const unsigned char *>(text.data()), text.size(),
                                                   &kind, 1, nullptr, nonce, send_key_.data());
        return out;
    }

    bool Session::open(unsigned char kind, const Bytes &data, std::string &text)
    {
        if (receive_key_.empty() || data.size() < COUNTER + TAG)
            return false;
        std::uint64_t counter = 0;
        for (std::size_t i = 0; i < COUNTER; ++i)
            counter |= std::uint64_t{data[i]} << (8 * i);
        if (counter != received_)
            return false;

        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        make_nonce(nonce, data.data());
        Bytes plain(data.size() - COUNTER - TAG + 1);
        unsigned long long size = 0;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(plain.data(), &size, nullptr, data.data() + COUNTER,
                                                       data.size() - COUNTER, &kind, 1, nonce,
                                                       receive_key_.data()) != 0)
            return false;
        ++received_;
        text.assign(plain.begin(), plain.begin() + size);
        sodium_memzero(plain.data(), plain.size());
        return true;
    }

    Offer offer(const Key &identity, const Bytes &from, const Bytes &to, const std::string &nick)
    {
        Offer result;
        result.kem = Identity::own(EVP_PKEY_Q_keygen(nullptr, nullptr, KEM));
        Bytes kem_public(KEM_PUBLIC);
        std::size_t size = kem_public.size();
        if (EVP_PKEY_get_raw_public_key(result.kem.get(), kem_public.data(), &size) != 1)
            throw std::runtime_error("could not export ML-KEM key");

        result.message = Identity::public_bytes(identity);
        append(result.message, kem_public);
        result.message.insert(result.message.end(), nick.begin(), nick.end());
        append(result.message, Identity::sign(identity, signed_data("CD-request", from, to, {}, result.message)));
        return result;
    }

    bool check_offer(const Bytes &message, const Bytes &from, const Bytes &to, std::string &nick)
    {
        if (!authentic("CD-request", message, from, to, {}))
            return false;
        nick.assign(message.begin() + SIGNED_OFFSET, message.end() - Protocol::SIGNATURE_SIZE);
        return true;
    }

    Bytes accept(const Key &identity, const Bytes &from, const Bytes &to, const Bytes &request, Session &session)
    {
        const Key peer = Identity::own(EVP_PKEY_new_raw_public_key_ex(
            nullptr, KEM, nullptr, request.data() + Protocol::PUBLIC_KEY_SIZE, KEM_PUBLIC));
        KeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, peer.get(), nullptr), &EVP_PKEY_CTX_free);
        Bytes ciphertext(KEM_CIPHERTEXT), secret(SECRET);
        std::size_t ciphertext_size = ciphertext.size(), secret_size = secret.size();
        if (!context || EVP_PKEY_encapsulate_init(context.get(), nullptr) != 1 ||
            EVP_PKEY_encapsulate(context.get(), ciphertext.data(), &ciphertext_size,
                                 secret.data(), &secret_size) != 1)
            throw std::runtime_error("ML-KEM encapsulation failed");

        Bytes answer = Identity::public_bytes(identity);
        append(answer, ciphertext);
        append(answer, Identity::sign(identity, signed_data("CD-accept", from, to, request, answer)));

        Bytes transcript = request;
        append(transcript, answer);
        session.start(secret, transcript, false);
        sodium_memzero(secret.data(), secret.size());
        return answer;
    }

    bool finish(const Offer &offer, const Bytes &from, const Bytes &to, const Bytes &answer, Session &session)
    {
        if (!offer.kem || answer.size() != SIGNED_OFFSET + Protocol::SIGNATURE_SIZE ||
            !authentic("CD-accept", answer, from, to, offer.message))
            return false;

        KeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, offer.kem.get(), nullptr), &EVP_PKEY_CTX_free);
        Bytes secret(SECRET);
        std::size_t size = secret.size();
        if (!context || EVP_PKEY_decapsulate_init(context.get(), nullptr) != 1 ||
            EVP_PKEY_decapsulate(context.get(), secret.data(), &size,
                                 answer.data() + Protocol::PUBLIC_KEY_SIZE, KEM_CIPHERTEXT) != 1)
            return false;

        Bytes transcript = offer.message;
        append(transcript, answer);
        session.start(secret, transcript, true);
        sodium_memzero(secret.data(), secret.size());
        return true;
    }
}
