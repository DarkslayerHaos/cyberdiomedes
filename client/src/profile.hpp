/**
 * @file profile.hpp
 * @brief Encrypted profile file: ML-DSA private key and contacts.
 */
#ifndef DIOMEDES_CLIENT_PROFILE_HPP
#define DIOMEDES_CLIENT_PROFILE_HPP

#include <filesystem>
#include <map>
#include <set>
#include <string>

#include "identity.hpp"

struct Profile
{
    Identity::Key key{nullptr, &EVP_PKEY_free};
    std::map<std::string, Identity::Bytes> contacts; // nick -> ID
    std::set<Identity::Bytes> blocked;
    bool contacts_only = false; // ignore requests from strangers
    std::filesystem::path path;
    Identity::Bytes salt, file_key;

    Profile() = default;
    ~Profile();
    void save() const;
};

/** %APPDATA%\CyberDiomedes on Windows, ~/.cyberdiomedes elsewhere. */
std::filesystem::path profile_path(const std::string &nick);
/** Asks for the password and loads the profile, or creates a new one. */
bool open_profile(Profile &profile, const std::string &nick);

#endif
