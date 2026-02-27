#!/bin/bash

if ! command -v whois &> /dev/null
then
    echo "whois command could not be found. Please install it first."
    exit
fi

# checking if jq command exists
if ! command -v jq &> /dev/null
then
    echo "jq command could not be found. Please install it first."
    exit
fi

ip="$1"

if [ -z "$ip" ]; then
    echo "Please provide an IP address."
    exit 1
fi

whois=$(whois "$ip")

# Check for error conditions in whois output
if echo "$whois" | grep -qi "not managed by the RIPE NCC\|address block not found\|this prefix is not managed\|NON-RIPE-NCC-MANAGED"; then
    country="XX"
    owner="Address block not managed"
elif echo "$whois" | grep -qi "Addresses from CNNIC"; then
    country="CN"
    owner="CNNIC"
fi

# get the country from whois output (only if not already determined to be an error)
if [ -z "$country" ]; then
    country=$(echo "$whois" | grep -i "country:" | head -n 1 | awk '{print $2}')
fi

country=$(echo "$country" | tr -s '[:space:]')

# Validate country is a proper 2-letter ISO code (exclude EU, XX, etc)
if [[ ! "$country" =~ ^[A-Z]{2}$ ]]; then
    country=""
fi

abuse=$(echo "$whois" | grep -iE "OrgAbuseEmail|abuse-email" | grep -ioE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" | head -1)
: ${abuse:=$(echo "$whois" | grep -iE "abuse-mailbox" | grep -ioE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" | head -1)}
: ${abuse:=$(echo "$whois" | grep -iE "Abuse contact for" | grep -ioE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" | head -1)}
: ${abuse:=$(echo "$whois" | grep -iE "OrgNOCEmail|noc" | grep -ioE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" | head -1)}
: ${abuse:=$(echo "$whois" | grep -iE "e-mail:" | grep -ioE "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}" | head -1)}

abuse=$(echo "$abuse" | tr -s '[:space:]')

# Get owner only if not already set (error case)
if [ -z "$owner" ] || [ "$owner" = "Address block not managed" ]; then
    netname=$(echo "$whois" | grep -i "^netname:" | head -n 1 | awk -F': ' '{print $2}' | xargs)
    orgname=$(echo "$whois" | grep -iE "^OrgName:|^org-name:" | head -n 1 | awk -F': ' '{print $2}' | xargs)
    
    # If netname looks like a brand (short, no many dashes), prefer it
    # Otherwise use org-name or descr
    if [ -n "$netname" ] && [ ${#netname} -lt 20 ] && ! echo "$netname" | grep -qiE "^[a-z]{2}-[a-z0-9]+-[a-z0-9]+|^NET-|^[a-z]+-[0-9]+-[0-9]+|^[A-Z]+-?[0-9]+$|^[A-Z]{2,}-[A-Z0-9]+"; then
        owner="$netname"
    else
        owner="$orgname"
    fi

    # For RIPE (no OrgName), extract from address field after role/nic-hdl (skip abuse entries)
    : ${owner:=$(echo "$whois" | awk '/^role:|^nic-hdl:/{if(tolower($0)~/abuse/)next;found=1}found && /^address:/{print; exit}' | awk -F': ' '{print $2}' | xargs)}
    
    : ${owner:=$(echo "$whois" | grep -iE "^owner:" | head -n 1 | awk -F': ' '{print $2}' | xargs)}
    : ${owner:=$(echo "$whois" | grep -i "^descr:" | grep -iE "Co\.|Inc|Ltd|Corp|Company|LLC" | head -n 1 | awk -F': ' '{print $2}' | xargs)}
    : ${owner:=$(echo "$whois" | grep -i "^descr:" | head -n 1 | awk -F': ' '{print $2}' | xargs)}
    : ${owner:=$(echo "$whois" | grep -i "^netname:" | head -n 1 | awk -F': ' '{print $2}' | xargs)}

    # Filter out clearly invalid owner values
    if echo "$owner" | grep -qiE "non-ripe|address.?block|begin token|end token|this (IP|prefix)|none|n\/a|^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$"; then
        owner=""
    fi
fi

owner=$(echo "$owner" | tr -s '[:space:]')

# prepare json output
json=$(jq -n \
    --arg ip "$ip" \
    --arg country "$country" \
    --arg abuse_email "$abuse" \
    --arg owner "$owner" \
    '{
        ip: $ip,
        country: $country,
        abuse_email: $abuse_email,
        owner: $owner
    }' \
    -c .
)

# minified json output
json=$(echo "$json" | jq -c .)
echo "$json"