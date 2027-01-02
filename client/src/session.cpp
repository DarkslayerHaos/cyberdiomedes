#include "session.hpp"

#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <sodium.h>
#include <ctime>

namespace
{
    using E2E::Bytes;
    using E2E::Key;
    using KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

    constexpr const char *KEM = "ML-KEM-1024";
    constexpr std::size_t PQ_PUBLIC = 1568;
    constexpr std::size_t PQ_CIPHERTEXT = 1568;
    constexpr std::size_t PQ_SECRET = 32;
    constexpr std::size_t EC_SIZE = 56; // X448 public key and shared secret
    // Hybrid layout: ML-KEM part followed by the X448 part.
    constexpr std::size_t KEM_PUBLIC = PQ_PUBLIC + EC_SIZE;
    constexpr std::size_t KEM_CIPHERTEXT = PQ_CIPHERTEXT + EC_SIZE; // X448: a one-time public key
    constexpr std::size_t COUNTER = 8;
    // Message: flags(1) | counter(8) | [KEM ciphertext | new KEM public key] | encrypted text
    constexpr unsigned char RATCHET = 1;
    constexpr std::size_t HEADER = 1 + COUNTER;
    constexpr std::size_t TIME = 8;                // request timestamp
    constexpr std::int64_t MAX_REQUEST_AGE = 300;  // seconds, also tolerates clock differences
    constexpr std::size_t RATCHET_DATA = KEM_CIPHERTEXT + KEM_PUBLIC;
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

    void make_nonce(unsigned char *nonce, std::uint64_t counter)
    {
        std::fill(nonce, nonce + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, 0);
        for (std::size_t i = 0; i < COUNTER; ++i)
            nonce[i] = static_cast<unsigned char>(counter >> (8 * i));
    }

    void wipe(Bytes &secret)
    {
        sodium_memzero(secret.data(), secret.size());
        secret.clear();
    }

    const Bytes CHAIN_SALT{'C', 'D', '-', 'r', 'a', 't', 'c', 'h', 'e', 't'};

    /** Symmetric ratchet: returns the key for one message and moves the chain forward. */
    Bytes next_key(Bytes &chain)
    {
        Bytes message = derive(chain, CHAIN_SALT, "CD message");
        Bytes next = derive(chain, CHAIN_SALT, "CD chain");
        wipe(chain);
        chain = std::move(next);
        return message;
    }

    /** KEM ratchet: mixes a new secret into the root key and gives a new chain. */
    void mix(Bytes &root, Bytes &chain, const Bytes &secret)
    {
        Bytes next_root = derive(secret, root, "CD root");
        wipe(chain);
        chain = derive(secret, root, "CD new chain");
        wipe(root);
        root = std::move(next_root);
    }

    Key new_ec_key(unsigned char *public_key)
    {
        Key key = Identity::own(EVP_PKEY_Q_keygen(nullptr, nullptr, "X448"));
        std::size_t size = EC_SIZE;
        if (EVP_PKEY_get_raw_public_key(key.get(), public_key, &size) != 1)
            throw std::runtime_error("could not export X448 key");
        return key;
    }

    /** X448 key agreement. Writes EC_SIZE bytes to out. */
    bool agree(const Key &ours, const unsigned char *their_public, unsigned char *out)
    {
        const Key peer{EVP_PKEY_new_raw_public_key_ex(nullptr, "X448", nullptr, their_public, EC_SIZE), &EVP_PKEY_free};
        KeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, ours.get(), nullptr), &EVP_PKEY_CTX_free);
        std::size_t size = EC_SIZE;
        return peer && context && EVP_PKEY_derive_init(context.get()) == 1 &&
               EVP_PKEY_derive_set_peer(context.get(), peer.get()) == 1 &&
               EVP_PKEY_derive(context.get(), out, &size) == 1 && size == EC_SIZE;
    }

    E2E::Keys new_kem_key(Bytes &public_key)
    {
        E2E::Keys keys;
        keys.pq = Identity::own(EVP_PKEY_Q_keygen(nullptr, nullptr, KEM));
        public_key.assign(KEM_PUBLIC, 0);
        std::size_t size = PQ_PUBLIC;
        if (EVP_PKEY_get_raw_public_key(keys.pq.get(), public_key.data(), &size) != 1)
            throw std::runtime_error("could not export ML-KEM key");
        keys.ec = new_ec_key(public_key.data() + PQ_PUBLIC);
        return keys;
    }

    /** Creates a shared secret for the peer: ML-KEM secret followed by the X448 secret. */
    Bytes encapsulate(const unsigned char *public_key, Bytes &secret)
    {
        const Key peer = Identity::own(EVP_PKEY_new_raw_public_key_ex(nullptr, KEM, nullptr, public_key, PQ_PUBLIC));
        KeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, peer.get(), nullptr), &EVP_PKEY_CTX_free);
        Bytes ciphertext(KEM_CIPHERTEXT);
        secret.assign(PQ_SECRET + EC_SIZE, 0);
        std::size_t ciphertext_size = PQ_CIPHERTEXT, secret_size = PQ_SECRET;
        if (!context || EVP_PKEY_encapsulate_init(context.get(), nullptr) != 1 ||
            EVP_PKEY_encapsulate(context.get(), ciphertext.data(), &ciphertext_size,
                                 secret.data(), &secret_size) != 1)
            throw std::runtime_error("ML-KEM encapsulation failed");
        const Key once = new_ec_key(ciphertext.data() + PQ_CIPHERTEXT);
        if (!agree(once, public_key + PQ_PUBLIC, secret.data() + PQ_SECRET))
            throw std::runtime_error("X448 key agreement failed");
        return ciphertext;
    }

    /** Both parts must succeed: there is no fallback to only one of them. */
    bool decapsulate(const E2E::Keys &keys, const unsigned char *ciphertext, Bytes &secret)
    {
        KeyContext context(EVP_PKEY_CTX_new_from_pkey(nullptr, keys.pq.get(), nullptr), &EVP_PKEY_CTX_free);
        secret.assign(PQ_SECRET + EC_SIZE, 0);
        std::size_t size = PQ_SECRET;
        return context && EVP_PKEY_decapsulate_init(context.get(), nullptr) == 1 &&
               EVP_PKEY_decapsulate(context.get(), secret.data(), &size, ciphertext, PQ_CIPHERTEXT) == 1 &&
               agree(keys.ec, ciphertext + PQ_CIPHERTEXT, secret.data() + PQ_SECRET);
    }
}

namespace E2E
{
    Session::~Session() { clear(); }

    void Session::clear()
    {
        wipe(root_);
        wipe(send_chain_);
        wipe(receive_chain_);
        own_ = {};
        peer_public_.clear();
        sent_ = received_ = 0;
    }

    void Session::start(const Bytes &secret, const Bytes &transcript, bool initiator, Keys own, Bytes peer_public)
    {
        clear();
        const Bytes salt = hash(transcript);
        root_ = derive(secret, salt, "CyberDiomedes-v3 root");
        Bytes forward = derive(secret, salt, "CyberDiomedes-v3 initiator");
        Bytes backward = derive(secret, salt, "CyberDiomedes-v3 responder");
        send_chain_ = initiator ? forward : backward;
        receive_chain_ = initiator ? backward : forward;
        wipe(forward);
        wipe(backward);
        own_ = std::move(own);
        peer_public_ = std::move(peer_public);
    }

    Bytes Session::seal(unsigned char kind, const std::string &text)
    {
        if (send_chain_.empty())
            throw std::runtime_error("no secure session");

        Bytes out(HEADER);
        for (std::size_t i = 0; i < COUNTER; ++i)
            out[1 + i] = static_cast<unsigned char>(sent_ >> (8 * i));

        // Our turn: start a new chain with new ML-KEM keys.
        if (!peer_public_.empty())
        {
            Bytes secret, public_key;
            const Bytes ciphertext = encapsulate(peer_public_.data(), secret);
            Keys next = new_kem_key(public_key);
            mix(root_, send_chain_, secret);
            wipe(secret);
            own_ = std::move(next);
            peer_public_.clear();
            out[0] = RATCHET;
            append(out, ciphertext);
            append(out, public_key);
        }

        // The header is authenticated together with the packet type.
        Bytes authenticated{kind};
        append(authenticated, out);

        Bytes key = next_key(send_chain_);
        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        make_nonce(nonce, sent_++);
        const std::size_t offset = out.size();
        out.resize(offset + text.size() + TAG);
        crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + offset, nullptr,
                                                   reinterpret_cast<const unsigned char *>(text.data()), text.size(),
                                                   authenticated.data(), authenticated.size(), nullptr, nonce, key.data());
        wipe(key);
        return out;
    }

    bool Session::open(unsigned char kind, const Bytes &data, std::string &text)
    {
        if (receive_chain_.empty() || data.size() < HEADER + TAG || data[0] > RATCHET)
            return false;
        std::uint64_t counter = 0;
        for (std::size_t i = 0; i < COUNTER; ++i)
            counter |= std::uint64_t{data[1 + i]} << (8 * i);
        if (counter != received_)
            return false;

        // Work on copies: a forged message must not move our state.
        Bytes root = root_, chain = receive_chain_, next_public;
        std::size_t offset = HEADER;
        if (data[0] == RATCHET)
        {
            Bytes secret;
            if (!own_.pq || data.size() < HEADER + RATCHET_DATA + TAG || !decapsulate(own_, data.data() + HEADER, secret))
                return false;
            mix(root, chain, secret);
            wipe(secret);
            next_public.assign(data.begin() + HEADER + KEM_CIPHERTEXT, data.begin() + HEADER + RATCHET_DATA);
            offset += RATCHET_DATA;
        }

        Bytes authenticated{kind};
        authenticated.insert(authenticated.end(), data.begin(), data.begin() + offset);

        Bytes key = next_key(chain);
        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        make_nonce(nonce, counter);
        Bytes plain(data.size() - offset - TAG + 1);
        unsigned long long size = 0;
        const bool valid = crypto_aead_xchacha20poly1305_ietf_decrypt(
                               plain.data(), &size, nullptr, data.data() + offset, data.size() - offset,
                               authenticated.data(), authenticated.size(), nonce, key.data()) == 0;
        wipe(key);
        if (!valid)
        {
            wipe(root);
            wipe(chain);
            return false;
        }

        wipe(root_);
        wipe(receive_chain_);
        root_ = std::move(root);
        receive_chain_ = std::move(chain);
        if (!next_public.empty())
        {
            own_ = {}; // used once
            peer_public_ = std::move(next_public);
        }
        ++received_;
        text.assign(plain.begin(), plain.begin() + size);
        sodium_memzero(plain.data(), plain.size());
        return true;
    }

    Offer offer(const Key &identity, const Bytes &from, const Bytes &to, const std::string &nick)
    {
        Offer result;
        Bytes kem_public;
        result.kem = new_kem_key(kem_public);

        result.message = Identity::public_bytes(identity);
        append(result.message, kem_public);
        const auto now = static_cast<std::uint64_t>(std::time(nullptr));
        for (std::size_t i = 0; i < TIME; ++i)
            result.message.push_back(static_cast<unsigned char>(now >> (8 * i)));
        result.message.insert(result.message.end(), nick.begin(), nick.end());
        append(result.message, Identity::sign(identity, signed_data("CD-request", from, to, {}, result.message)));
        return result;
    }

    bool check_offer(const Bytes &message, const Bytes &from, const Bytes &to, std::string &nick)
    {
        if (message.size() < SIGNED_OFFSET + TIME + Protocol::SIGNATURE_SIZE ||
            !authentic("CD-request", message, from, to, {}))
            return false;
        std::uint64_t sent = 0;
        for (std::size_t i = 0; i < TIME; ++i)
            sent |= std::uint64_t{message[SIGNED_OFFSET + i]} << (8 * i);
        // An old request, kept and delivered later, is refused.
        const std::int64_t age = static_cast<std::int64_t>(std::time(nullptr)) - static_cast<std::int64_t>(sent);
        if (age > MAX_REQUEST_AGE || age < -MAX_REQUEST_AGE)
            return false;
        nick.assign(message.begin() + SIGNED_OFFSET + TIME, message.end() - Protocol::SIGNATURE_SIZE);
        return true;
    }

    Bytes proof(const Key &identity, const std::string &label, const Bytes &from, const Bytes &to,
                const Bytes &reference)
    {
        Bytes message = Identity::public_bytes(identity);
        append(message, Identity::sign(identity, signed_data(label, from, to, reference, message)));
        return message;
    }

    bool check_proof(const Bytes &message, const std::string &label, const Bytes &from, const Bytes &to,
                     const Bytes &reference)
    {
        if (message.size() != Protocol::PUBLIC_KEY_SIZE + Protocol::SIGNATURE_SIZE)
            return false;
        const Bytes public_key(message.begin(), message.begin() + Protocol::PUBLIC_KEY_SIZE);
        if (Identity::make_id(public_key) != from)
            return false;
        return Identity::verify(Identity::from_public(public_key.data(), public_key.size()),
                                signed_data(label, from, to, reference, public_key),
                                message.data() + public_key.size(), Protocol::SIGNATURE_SIZE);
    }

    Bytes accept(const Key &identity, const Bytes &from, const Bytes &to, const Bytes &request, Session &session)
    {
        Bytes secret, ratchet_public;
        const Bytes ciphertext = encapsulate(request.data() + Protocol::PUBLIC_KEY_SIZE, secret);
        Keys ratchet = new_kem_key(ratchet_public);

        Bytes answer = Identity::public_bytes(identity);
        append(answer, ciphertext);
        append(answer, ratchet_public);
        append(answer, Identity::sign(identity, signed_data("CD-accept", from, to, request, answer)));

        Bytes transcript = request;
        append(transcript, answer);
        session.start(secret, transcript, false, std::move(ratchet), {});
        sodium_memzero(secret.data(), secret.size());
        return answer;
    }

    bool finish(const Offer &offer, const Bytes &from, const Bytes &to, const Bytes &answer, Session &session)
    {
        if (!offer.kem.pq || answer.size() != SIGNED_OFFSET + KEM_PUBLIC + Protocol::SIGNATURE_SIZE ||
            !authentic("CD-accept", answer, from, to, offer.message))
            return false;

        Bytes secret;
        if (!decapsulate(offer.kem, answer.data() + Protocol::PUBLIC_KEY_SIZE, secret))
            return false;

        Bytes transcript = offer.message;
        append(transcript, answer);
        session.start(secret, transcript, true, Keys{},
                      Bytes(answer.begin() + SIGNED_OFFSET, answer.begin() + SIGNED_OFFSET + KEM_PUBLIC));
        sodium_memzero(secret.data(), secret.size());
        return true;
    }
}
