#!/usr/bin/env bash
# Isolate generated sdkconfig and build output for each profile.
set -euo pipefail
cd "$(dirname "$0")/.."
profile=${1:-}
case "$profile" in
  production) layers='sdkconfig.defaults;sdkconfig.defaults.production' ;;
  experimental) layers='sdkconfig.defaults;sdkconfig.defaults.experimental' ;;
  simulation) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation' ;;
  simulation-nopsram) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation;sdkconfig.shared-pcb-diag;sdkconfig.shared-local-sntp-test' ;;
  simulation-n16r8) layers='sdkconfig.defaults;sdkconfig.n16r8;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation;sdkconfig.shared-pcb-diag;sdkconfig.shared-local-sntp-test' ;;
  simulation-low-memory) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation;sdkconfig.shared-pcb-diag;sdkconfig.shared-local-sntp-test;sdkconfig.shared-worker-2mss-test' ;;
  simulation-heap-guard) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation;sdkconfig.shared-pcb-diag;sdkconfig.shared-local-sntp-test;sdkconfig.shared-heap-guard' ;;
  simulation-heap-forensics) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation;sdkconfig.shared-pcb-diag;sdkconfig.shared-local-sntp-test;sdkconfig.shared-heap-forensics' ;;
  simulation-direct-dns-test) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation;sdkconfig.direct-dns-fixture-test' ;;
  simulation-timewait-test) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.defaults.simulation;sdkconfig.timewait-unread-test' ;;
  hardware-no-psram) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.hardware-no-psram' ;;
  hardware-psram-2m) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.hardware-psram-2m' ;;
  hardware-psram-2m-perf) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.hardware-psram-2m;sdkconfig.hardware-psram-2m-perf' ;;
  hardware-lab) layers='sdkconfig.defaults;sdkconfig.defaults.experimental;sdkconfig.shared-hardware-abort' ;;
  *) printf 'Usage: %s {production|experimental|simulation|simulation-nopsram|simulation-direct-dns-test|simulation-timewait-test|hardware-no-psram|hardware-psram-2m|hardware-psram-2m-perf|simulation-n16r8|simulation-low-memory|simulation-heap-guard|simulation-heap-forensics|hardware-lab}\n' "$0" >&2; exit 2 ;;
esac
prefixed=
IFS=';' read -ra parts <<< "$layers"
for part in "${parts[@]}"; do
  prefixed+="${prefixed:+;}configs/${part}"
done
layers=$prefixed
mkdir -p build-profiles
export SDKCONFIG_DEFAULTS="$layers"
if [[ -f "build-profiles/sdkconfig.$profile" ]]; then
  idf.py -B "build-profiles/$profile" -D "SDKCONFIG=$PWD/build-profiles/sdkconfig.$profile" build
else
  idf.py -B "build-profiles/$profile" -D "SDKCONFIG=$PWD/build-profiles/sdkconfig.$profile" set-target esp32s3 build
fi
if [[ $profile == simulation-nopsram ]]; then
  python tests/check_simulation_rc_config.py "build-profiles/sdkconfig.$profile" --psram none
elif [[ $profile == simulation-n16r8 ]]; then
  python tests/check_simulation_rc_config.py "build-profiles/sdkconfig.$profile" --psram 8m
elif [[ $profile == simulation-low-memory ]]; then
  python tests/check_simulation_rc_config.py "build-profiles/sdkconfig.$profile" --psram none --send-mss 2
elif [[ $profile == simulation-heap-guard ]]; then
  python tests/check_simulation_rc_config.py "build-profiles/sdkconfig.$profile" --psram none
  grep -q '^CONFIG_HEAP_POISONING_LIGHT=y$' "build-profiles/sdkconfig.$profile"
elif [[ $profile == simulation-heap-forensics ]]; then
  python tests/check_simulation_rc_config.py "build-profiles/sdkconfig.$profile" --psram none
  grep -q '^CONFIG_HEAP_POISONING_LIGHT=y$' "build-profiles/sdkconfig.$profile"
  grep -q '^CONFIG_HEAP_TRACING_STANDALONE=y$' "build-profiles/sdkconfig.$profile"
  grep -q '^CONFIG_PROXY_HEAP_FORENSICS=y$' "build-profiles/sdkconfig.$profile"
fi
if [[ $profile == production ]]; then
  PROXY_PRODUCTION_BUILD="build-profiles/$profile" python tests/check_production_build.py
fi
if [[ $profile == hardware-no-psram ]]; then
  python tests/check_hardware_no_psram_build.py
fi
if [[ $profile == hardware-psram-2m ]]; then
  cfg="build-profiles/$profile/config/sdkconfig.h"
  grep -q '^#define CONFIG_SPIRAM 1$' "$cfg"
  grep -q '^#define CONFIG_SPIRAM_MODE_QUAD 1$' "$cfg"
  grep -q '^#define CONFIG_SPIRAM_TYPE_ESPPSRAM16 1$' "$cfg"
  grep -q '^#define CONFIG_SPIRAM_SPEED_80M 1$' "$cfg"
  grep -q '^#define CONFIG_PROXY_TX_CHUNK_BYTES 8192$' "$cfg"
  grep -q '^#define CONFIG_PROXY_MAX_RELAY_CONNECTIONS 12$' "$cfg"
  if grep -q '^#define CONFIG_SPIRAM_MODE_OCT 1$' "$cfg"; then
    printf '2 MiB PSRAM profile must stay in quad mode\n' >&2; exit 1
  fi
  if grep -q '^#define CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP 1$' "$cfg"; then
    printf 'Wi-Fi and lwIP must stay in internal RAM\n' >&2; exit 1
  fi
fi
if [[ $profile == hardware-psram-2m-perf ]]; then
  cfg="build-profiles/$profile/config/sdkconfig.h"
  grep -q '^#define CONFIG_SPIRAM_MODE_QUAD 1$' "$cfg"
  grep -q '^#define CONFIG_PROXY_SHARED_UP_CHUNK 8192$' "$cfg"
  grep -q '^#define CONFIG_PROXY_FRAME_POOL_BUDGET 262144$' "$cfg"
  grep -q '^#define CONFIG_PROXY_FRAME_POOL_LARGE 12$' "$cfg"
  grep -q '^#define CONFIG_LWIP_TCP_WND_DEFAULT 5760$' "$cfg"
  grep -q '^#define CONFIG_LWIP_TCP_SND_BUF_DEFAULT 11520$' "$cfg"
  grep -q '^#define CONFIG_PROXY_MAX_RELAY_CONNECTIONS 12$' "$cfg"
  grep -q '^#define CONFIG_LWIP_TCP_MSS 1440$' "$cfg"
  if grep -q '^#define CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP 1$' "$cfg"; then
    printf 'Wi-Fi and lwIP must stay in internal RAM\n' >&2; exit 1
  fi
fi
if [[ $profile == hardware-lab ]]; then
  cfg="build-profiles/$profile/config/sdkconfig.h"
  grep -q '^#define CONFIG_PROXY_SHARED_ABORTIVE_CLOSE_TEST 1$' "$cfg"
  if grep -q '^#define CONFIG_PROXY_WIFI_INJECT_SELFTEST 1$' "$cfg"; then
    printf 'hardware lab must not contain Wi-Fi injection\n' >&2; exit 1
  fi
  python tests/check_hardware_lab_build.py
fi
python scripts/archive_build.py "$profile"
