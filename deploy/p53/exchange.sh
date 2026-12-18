#!/usr/bin/env bash
set -euo pipefail
cd /opt/gcb-p53/app
unit=gcb-public.service
command=$(systemctl show -p ExecStart --value "$unit")
[[ "$command" == *"/etc/gcb-public/cloud.toml"* ]]
python=$(sed -n 's/^{ path=\([^ ;]*\) ;.*/\1/p' <<< "$command")
[[ -x "$python" ]]
umask 077
[[ "$python" == /opt/gcb-p53/venv/bin/python ]]
[[ "$(systemctl show -p Environment --value "$unit")" == "GCB_EXTENDED_CAPACITY=1" ]]
exec sudo -n -u gcb env -i PATH=/usr/bin:/bin GCB_EXTENDED_CAPACITY=1 "$python" -E -s -B -m deploy.p43c.transfer "$@"
