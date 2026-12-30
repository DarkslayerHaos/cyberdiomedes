#include "tls.hpp"
#include "fingerprint.hpp"

#include <openssl/pem.h>
#include <openssl/rand.h>
#include <fstream>
#include <memory>

namespace
{
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
    using File = std::unique_ptr<BIO, decltype(&BIO_free)>;

    File open_file(const std::filesystem::path &path, const char *mode)
    {
        File file(BIO_new_file(path.string().c_str(), mode), &BIO_free);
        if (!file)
            throw std::runtime_error("could not open " + path.string());
        return file;
    }

    /** Self-signed certificate. Clients trust it by its fingerprint only. */
    void create(const std::filesystem::path &certificate_path, const std::filesystem::path &key_path)
    {
        Key key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87"), &EVP_PKEY_free);
        Certificate certificate(X509_new(), &X509_free);
        using Name = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>;
        Name name(X509_NAME_new(), &X509_NAME_free);

        unsigned int serial = 0;

        if (!key || !certificate || !name ||
            RAND_bytes(reinterpret_cast<unsigned char *>(&serial), sizeof(serial)) != 1)
            throw std::runtime_error("could not create the TLS key");

        if (X509_set_version(certificate.get(), 2) != 1 ||
            ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), static_cast<long>(serial >> 1)) != 1 ||
            !X509_gmtime_adj(X509_getm_notBefore(certificate.get()), 0) ||
            !X509_time_adj_ex(X509_getm_notAfter(certificate.get()), 3650, 0, nullptr) ||
            X509_set_pubkey(certificate.get(), key.get()) != 1)
            throw std::runtime_error("could not configure the certificate");

        if (X509_NAME_add_entry_by_txt(
                name.get(), "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char *>("diomedes"),
                -1, -1, 0) != 1)
            throw std::runtime_error("could not set certificate CN");

        if (X509_set_subject_name(certificate.get(), name.get()) != 1 ||
            X509_set_issuer_name(certificate.get(), name.get()) != 1)
            throw std::runtime_error("could not set certificate name");

        if (X509_sign(certificate.get(), key.get(), nullptr) <= 0)
            throw std::runtime_error("could not sign the certificate");

        const File key_file = open_file(key_path, "wb");
        if (PEM_write_bio_PrivateKey(key_file.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
            throw std::runtime_error("could not write server.key");

        std::filesystem::permissions(
            key_path,
            std::filesystem::perms::owner_read |
                std::filesystem::perms::owner_write);

        const File certificate_file = open_file(certificate_path, "wb");
        if (PEM_write_bio_X509(certificate_file.get(), certificate.get()) != 1)
            throw std::runtime_error("could not write server.crt");
    }

}

std::string setup_tls(asio::ssl::context &context, const std::filesystem::path &directory)
{
    const auto certificate_path = directory / "server.crt";
    const auto key_path = directory / "server.key";
    const bool has_certificate = std::filesystem::exists(certificate_path);
    if (has_certificate != std::filesystem::exists(key_path))
        throw std::runtime_error("server.crt and server.key must both exist (delete the other one to recreate)");
    if (!has_certificate)
        create(certificate_path, key_path);

    SSL_CTX_set_min_proto_version(context.native_handle(), TLS1_3_VERSION);
    context.use_certificate_chain_file(certificate_path.string());
    context.use_private_key_file(key_path.string(), asio::ssl::context::pem);

    const std::string fingerprint = fingerprint_of(SSL_CTX_get0_certificate(context.native_handle()));
    std::ofstream(directory / "fingerprint.txt") << fingerprint << '\n';
    return fingerprint;
}
