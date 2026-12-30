/**
 * @file fingerprint.hpp
 * @brief SHA-256 fingerprint of a TLS certificate.
 */
#ifndef DIOMEDES_FINGERPRINT_HPP
#define DIOMEDES_FINGERPRINT_HPP

#include <openssl/x509.h>
#include <cctype>
#include <cstdio>
#include <stdexcept>
#include <string>

/** @return 32 bytes as "AA:BB:...". */
inline std::string fingerprint_of(X509 *certificate)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    if (!certificate || X509_digest(certificate, EVP_sha256(), digest, &size) != 1)
        throw std::runtime_error("could not read the certificate fingerprint");
    std::string text;
    for (unsigned int i = 0; i < size; ++i)
    {
        char pair[4];
        std::snprintf(pair, sizeof(pair), "%02X", digest[i]);
        text += (i ? ":" : "") + std::string(pair);
    }
    return text;
}

/** Keeps only hex digits, in upper case, so that formats can be compared. */
inline std::string normalize_fingerprint(const std::string &text)
{
    std::string out;
    for (const unsigned char character : text)
        if (std::isxdigit(character))
            out += static_cast<char>(std::toupper(character));
    return out;
}

#endif
