#!/bin/bash
# Runs inside the Wazuh container before Wazuh starts, and tightens its settings.
set -euo pipefail
conf=/etc/wazuh-manager/wazuh-manager.conf

# Agents older than version 5 used port 1514 with a weaker protocol. UCD does not.
sed -i '/<legacy>/,/<\/legacy>/ s|<enabled>.*</enabled>|<enabled>no</enabled>|' "$conf"
# A new agent never takes the place of an existing one with the same name.
grep -q '<force>' "$conf" || sed -i 's|^  </auth>|    <force><enabled>no</enabled></force>\n  </auth>|' "$conf"

check=/var/wazuh-manager/bin/wazuh-manager-conf
[ "$($check get remote.legacy.enabled)" = false ] && [ "$($check get auth.force.enabled)" = false ] \
  || { echo "UCD settings were not accepted by Wazuh" >&2; $check validate; kill 1; exit 1; }
