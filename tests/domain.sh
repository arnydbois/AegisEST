#!/bin/bash
#===============================================================================================================
# Name        : domain.sh
# Version     : 0.1.0-dev
# Author      : GASTIGER Arnaud
# Function    : Creates a disposable Active Directory domain with Samba.
# Description : The domain LAB only listens on this computer, and accepts connections that are not encrypted. For the
#               tests of the assistant that prepares the domain. Needs Ubuntu, the package samba-ad-dc and root.
# Usage       : sudo bash tests/domain.sh [folder]
#===============================================================================================================
set -euo pipefail

folder=${1:-$(mktemp -d)}
/usr/bin/python3 /usr/bin/samba-tool domain provision --realm=LAB.EXAMPLE.COM --domain=LAB --adminpass=Disposable-1 \
    --server-role=dc --dns-backend=SAMBA_INTERNAL --base-schema=2019 --function-level=2016 --targetdir="$folder" \
    --option='ad dc functional level = 2016' > "$folder/provision.log" 2>&1 || { tail -20 "$folder/provision.log"; exit 1; }
sed -i 's/^\[global\]/[global]\n\tinterfaces = lo\n\tbind interfaces only = yes\n\tserver services = ldap\n\tldap server require strong auth = no/' \
    "$folder/etc/smb.conf"
# Another user, who may not change the domain.
/usr/bin/python3 /usr/bin/samba-tool user create reader Disposable-2 -H "$folder/private/sam.ldb" > /dev/null
samba -s "$folder/etc/smb.conf" -D

# The directory answers a moment after the start.
for _ in $(seq 30); do
    if (exec 3<>/dev/tcp/127.0.0.1/389) 2>/dev/null; then
        echo "The domain LAB is ready in $folder."
        exit 0
    fi
    sleep 1
done
echo "The domain does not answer." >&2
exit 1
