#!/bin/bash

# Asking user to enter a new password
echo "Enter password to hash: "
read -sp "> " password

# Hashing the password with bcrypt
hash=$(openssl passwd -5 "$password")
echo

# Escaping special characters
escaped_hash=$(printf '%s' "$hash" | sed 's/[\/&]/\\&/g')

# Updating the .env file
if grep -q "^WHOIS_AUTH_HASH=" .env; then
    # If WHOIS_AUTH_HASH is already defined, update it
    sed -i "s/^WHOIS_AUTH_HASH=.*/WHOIS_AUTH_HASH=$escaped_hash/" .env
else
    # If WHOIS_AUTH_HASH is not defined, add it
    echo "WHOIS_AUTH_HASH=$hash" >> .env
fi