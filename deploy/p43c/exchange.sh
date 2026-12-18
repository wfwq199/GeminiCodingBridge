#!/usr/bin/env bash
# Enter only the active development release, with the existing operator's OS grant.
set -euo pipefail
cd /opt/gcb-p43c/app
[[ $(systemctl show -p WorkingDirectory --value gcb-public.service) == "$PWD" ]]
python=$(systemctl show -p ExecStart --value gcb-public.service | sed -n 's/^{ path=\([^ ;]*\) ;.*/\1/p')
[[ -x $python ]]
umask 077
exec sudo -n -u gcb "$python" -E -s -B -m deploy.p43c.transfer "$@"
