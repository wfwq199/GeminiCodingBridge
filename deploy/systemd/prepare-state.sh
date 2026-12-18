#!/usr/bin/env bash
# New host only. Refuse to replace a project store, exchange file or existing jail.
set -euo pipefail
[[ $EUID == 0 ]] || { echo "Run as root on the target host" >&2; exit 1; }
id gcb >/dev/null
[[ $(id -gn gcb) == gcb && $(id -u gcb) -ne 0 ]]
states=(gcb-public-audit gcb-p43c-projects gcb-p43c-runs gcb-p43c-results gcb-p51-deliveries)
io=/var/lib/gcb-p43a-io
jail=/opt/gcb-p53/jail
for p in "$io" "$jail" "${states[@]/#/\/var\/lib\/}"; do
    [[ ! -e "$p" && ! -L "$p" ]] || { echo "Existing path: $p" >&2; exit 1; }
done
[[ $(findmnt -n -o FSTYPE -T /var/lib) == ext4 ]] || {
    echo "Expected ext4 storage" >&2; exit 1;
}
umask 077
for state in "${states[@]}"; do
    install -d -o gcb -g gcb -m 0700 "/var/lib/$state"
done
install -d -o gcb -g gcb -m 0755 /var/lib/gcb-p43c-projects/.worker-input
install -d -o root -g root -m 0755 "$jail"
install -d -o root -g gcb -m 0750 "$io"
for n in stdout stderr; do
    mkfifo "$io/$n"
    chown root:gcb "$io/$n"
    chmod 0640 "$io/$n"
done
for n in input.json cache.in; do
    install -o root -g gcb -m 0664 /dev/null "$io/$n"
done
for n in artifact.out cache.out sources.out; do
    install -o root -g gcb -m 0666 /dev/null "$io/$n"
done
