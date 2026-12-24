#!/bin/sh
# Simulated ssh brute force (requirement SIM-5): N wrong-password logins so that
# sshd logs "Failed password ... from <ip>" and pfband bans the source.
#   original/sim/ssh_bruteforce.sh <target-ip> [attempts=10] [user=qnxuser]
# Needs OpenSSH >= 8.4 on the attacking machine (SSH_ASKPASS_REQUIRE).
set -u
target=${1:?usage: ssh_bruteforce.sh <ip> [attempts] [user]}
n=${2:-10}
user=${3:-qnxuser}
askpass=$(mktemp)
trap 'rm -f "$askpass"' EXIT
printf '#!/bin/sh\necho wrong-password-%s\n' "$$" > "$askpass"
chmod 700 "$askpass"
i=1
while [ "$i" -le "$n" ]; do
  SSH_ASKPASS="$askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o NumberOfPasswordPrompts=1 -o ConnectTimeout=3 \
        "$user@$target" true </dev/null >/dev/null 2>&1
  echo "attempt $i/$n: rc=$?"
  i=$((i + 1))
done
