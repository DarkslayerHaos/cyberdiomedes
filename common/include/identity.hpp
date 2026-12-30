/**
 * @file identity.hpp
 * @brief ML-DSA-87 identity: keys, signatures and the public ID.
 */
#ifndef DIOMEDES_IDENTITY_HPP
#define DIOMEDES_IDENTITY_HPP

#include <openssl/evp.h>
#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "protocol.hpp"

namespace Identity
{
    using Bytes = std::vector<unsigned char>;
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    inline constexpr const char *ALGORITHM = "ML-DSA-87";

    inline Key own(EVP_PKEY *key)
    {
        if (!key)
            throw std::runtime_error("ML-DSA key error (OpenSSL 3.5+ is required)");
        return Key(key, &EVP_PKEY_free);
    }

    inline Key generate() { return own(EVP_PKEY_Q_keygen(nullptr, nullptr, ALGORITHM)); }

    inline Key from_private(const unsigned char *data, std::size_t size)
    {
        return own(EVP_PKEY_new_raw_private_key_ex(nullptr, ALGORITHM, nullptr, data, size));
    }

    inline Key from_public(const unsigned char *data, std::size_t size)
    {
        return own(EVP_PKEY_new_raw_public_key_ex(nullptr, ALGORITHM, nullptr, data, size));
    }

    inline Bytes public_bytes(const Key &key)
    {
        Bytes out(Protocol::PUBLIC_KEY_SIZE);
        std::size_t size = out.size();
        if (EVP_PKEY_get_raw_public_key(key.get(), out.data(), &size) != 1 || size != out.size())
            throw std::runtime_error("could not export public key");
        return out;
    }

    /** What the login signature covers: label, server fingerprint and nonce. */
    inline Bytes login_message(const std::string &server_fingerprint, const unsigned char *nonce)
    {
        const std::string label = "CyberDiomedes-login-v2";
        Bytes message(label.begin(), label.end());
        message.insert(message.end(), server_fingerprint.begin(), server_fingerprint.end());
        message.insert(message.end(), nonce, nonce + Protocol::NONCE_SIZE);
        return message;
    }

    inline Bytes sign(const Key &key, const Bytes &message)
    {
        Context context(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        Bytes signature(Protocol::SIGNATURE_SIZE);
        std::size_t size = signature.size();
        if (!context ||
            EVP_DigestSignInit_ex(context.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) != 1 ||
            EVP_DigestSign(context.get(), signature.data(), &size, message.data(), message.size()) != 1)
            throw std::runtime_error("signing failed");
        signature.resize(size);
        return signature;
    }

    inline bool verify(const Key &key, const Bytes &message, const unsigned char *signature, std::size_t size)
    {
        Context context(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        return context &&
               EVP_DigestVerifyInit_ex(context.get(), nullptr, nullptr, nullptr, nullptr, key.get(), nullptr) == 1 &&
               EVP_DigestVerify(context.get(), signature, size, message.data(), message.size()) == 1;
    }

    /** ID = first 16 bytes of SHA-256(public key). */
    inline Bytes make_id(const Bytes &public_key)
    {
        unsigned char digest[EVP_MAX_MD_SIZE];
        if (EVP_Digest(public_key.data(), public_key.size(), digest, nullptr, EVP_sha256(), nullptr) != 1)
            throw std::runtime_error("hashing failed");
        return Bytes(digest, digest + Protocol::ID_SIZE);
    }

    inline std::string to_hex(const unsigned char *id)
    {
        const char *digits = "0123456789abcdef";
        std::string text;
        for (std::size_t i = 0; i < Protocol::ID_SIZE; ++i)
        {
            if (i && i % 4 == 0)
                text += '-';
            text += digits[id[i] >> 4];
            text += digits[id[i] & 15];
        }
        return text;
    }

    /** Accepts 32 hex digits, dashes optional. @return empty if invalid. */
    inline Bytes from_hex(std::string text)
    {
        text.erase(std::remove(text.begin(), text.end(), '-'), text.end());
        if (text.size() != Protocol::ID_SIZE * 2 ||
            text.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
            return {};
        Bytes id;
        for (std::size_t i = 0; i < text.size(); i += 2)
            id.push_back(static_cast<unsigned char>(std::stoi(text.substr(i, 2), nullptr, 16)));
        return id;
    }
}

#endif
