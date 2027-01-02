#include "profile.hpp"
#include "console.hpp"

#include <sodium.h>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>

using Identity::Bytes;

namespace
{
    // File: "CDID" | version | salt | nonce | ciphertext (header is authenticated)
    const std::string MAGIC = "CDID\x01";
    constexpr std::size_t SALT = crypto_pwhash_SALTBYTES;
    constexpr std::size_t NONCE = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t TAG = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    constexpr std::size_t PRIVATE_KEY = 4896; // ML-DSA-87

    Bytes derive(const std::string &password, const Bytes &salt)
    {
        Bytes key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
        if (crypto_pwhash(key.data(), key.size(), password.data(), password.size(), salt.data(),
                          crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE,
                          crypto_pwhash_ALG_ARGON2ID13) != 0)
            throw std::runtime_error("not enough memory for Argon2id");
        return key;
    }

    void wipe(std::string &text) { sodium_memzero(text.data(), text.size()); }
}

Profile::~Profile() { sodium_memzero(file_key.data(), file_key.size()); }

void Profile::save() const
{
    Bytes plain;
    // Reserve everything first: growing would leave copies of the private key in memory.
    plain.reserve(PRIVATE_KEY + 64 * (contacts.size() + blocked.size() + 1));
    plain.resize(PRIVATE_KEY);
    std::size_t size = plain.size();
    if (EVP_PKEY_get_raw_private_key(key.get(), plain.data(), &size) != 1 || size != PRIVATE_KEY)
        throw std::runtime_error("could not export private key");
    for (const auto &[nick, id] : contacts)
    {
        const std::string line = nick + " " + Identity::to_hex(id.data()) + "\n";
        plain.insert(plain.end(), line.begin(), line.end());
    }

    // "!" and "*" are not valid nicks, so they can mark other settings.
    for (const auto &id : blocked)
    {
        const std::string line = "! " + Identity::to_hex(id.data()) + "\n";
        plain.insert(plain.end(), line.begin(), line.end());
    }
    if (contacts_only)
    {
        const std::string line = "* on\n";
        plain.insert(plain.end(), line.begin(), line.end());
    }

    Bytes file(MAGIC.begin(), MAGIC.end());
    file.insert(file.end(), salt.begin(), salt.end());
    Bytes nonce(NONCE);
    randombytes_buf(nonce.data(), nonce.size());
    file.insert(file.end(), nonce.begin(), nonce.end());

    Bytes cipher(plain.size() + TAG);
    crypto_aead_xchacha20poly1305_ietf_encrypt(cipher.data(), nullptr, plain.data(), plain.size(),
                                               file.data(), file.size(), nullptr,
                                               nonce.data(), file_key.data());
    sodium_memzero(plain.data(), plain.size());
    file.insert(file.end(), cipher.begin(), cipher.end());

    // Write a temporary file first, so a crash cannot destroy the identity.
    auto temporary = path;
    temporary += ".tmp";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        // Only the owner may read it (matters on Linux). Done while the file is still empty.
        namespace fs = std::filesystem;
        std::error_code ignored;
        fs::permissions(path.parent_path(), fs::perms::owner_all, ignored);
        fs::permissions(temporary, fs::perms::owner_read | fs::perms::owner_write, ignored);
        out.write(reinterpret_cast<const char *>(file.data()), static_cast<std::streamsize>(file.size()));
        out.flush();
        if (!out)
            throw std::runtime_error("could not write the profile");
    }
    std::filesystem::rename(temporary, path);
}

std::filesystem::path profile_path(const std::string &nick)
{
#ifdef _WIN32
    const char *base = std::getenv("APPDATA");
    const char *folder = "CyberDiomedes";
#else
    const char *base = std::getenv("HOME");
    const char *folder = ".cyberdiomedes";
#endif
    if (!base)
        throw std::runtime_error("could not find the user folder");
    return std::filesystem::path(base) / folder / (nick + ".bin");
}

bool open_profile(Profile &profile, const std::string &nick)
{
    profile.path = profile_path(nick);

    if (!std::filesystem::exists(profile.path))
    {
        std::cout << '\n'
                  << Console::paint("93", "  ! New profile. The password cannot be recovered.") << '\n'
                  << Console::paint("90", "    Use at least 8 characters.") << "\n\n";
        std::string first, second;
        for (;;)
        {
            if (!Console::read_password(Console::field("new password"), first) ||
                !Console::read_password(Console::field("repeat password"), second))
                return false;

            if (first.size() < 8)
                std::cout << Console::paint("91", "  x Too short: use at least 8 characters.") << '\n';
            else if (first != second)
                std::cout << Console::paint("91", "  x Passwords do not match, try again.") << '\n';
            else
                break;
        }

        profile.salt.resize(SALT);
        randombytes_buf(profile.salt.data(), SALT);
        profile.file_key = derive(first, profile.salt);
        wipe(first);
        wipe(second);
        profile.key = Identity::generate();
        std::filesystem::create_directories(profile.path.parent_path());
        profile.save();
        return true;
    }

    std::ifstream in(profile.path, std::ios::binary);
    const Bytes file{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    const std::size_t header = MAGIC.size() + SALT + NONCE;
    if (file.size() < header + PRIVATE_KEY + TAG || !std::equal(MAGIC.begin(), MAGIC.end(), file.begin()))
        throw std::runtime_error("invalid profile file");

    std::string password;
    if (!Console::read_password(Console::field("password"), password))
        return false;
    profile.salt.assign(file.begin() + MAGIC.size(), file.begin() + MAGIC.size() + SALT);
    profile.file_key = derive(password, profile.salt);
    wipe(password);

    Bytes plain(file.size() - header - TAG);
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(plain.data(), nullptr, nullptr, file.data() + header,
                                                   file.size() - header, file.data(), header,
                                                   file.data() + header - NONCE, profile.file_key.data()) != 0)
        throw std::runtime_error("wrong password or damaged profile");

    profile.key = Identity::from_private(plain.data(), PRIVATE_KEY);
    std::istringstream lines(std::string(plain.begin() + PRIVATE_KEY, plain.end()));
    std::string name, hex;
    while (lines >> name >> hex)
    {
        if (name == "!")
            profile.blocked.insert(Identity::from_hex(hex));
        else if (name == "*")
            profile.contacts_only = true;
        else
            profile.contacts[name] = Identity::from_hex(hex);
    }
    sodium_memzero(plain.data(), plain.size());
    return true;
}
