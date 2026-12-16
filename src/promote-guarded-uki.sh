set -euo pipefail
settings=$1
prefix=$(jq -er '.entryPrefix' "$settings")
state=$(jq -er '.stateDir' "$settings")
esp=$(jq -er '.esp' "$settings")
bundle=$(jq -er '.bundle' "$settings")
provider=$(jq -er '.provider' "$settings")
readyUnit=$(jq -er '.readyUnit' "$settings")
[[ "$prefix" =~ ^[a-z0-9][a-z0-9-]*$ ]]

exec 9>"/run/$prefix-uki-update.lock"
flock 9
status=$(bootctl --esp-path="$esp" status --no-pager)
grep -Eq '^[[:space:]]*Secure Boot:[[:space:]]+enabled \(user\)' <<<"$status" || exit 0
entry=$(sed -n 's/^[[:space:]]*Current Entry: //p' <<<"$status")
[[ "$entry" =~ ^${prefix}-guarded-[a-z0-9][a-z0-9-]*\.efi$ ]] || exit 0
work=$state/updates/${entry%.efi}
[[ -f "$work/promote-after-unlock" ]] || exit 0
[[ $(readlink -f "$work/system") == "$(readlink -f /run/booted-system)" ]] || exit 0
systemctl is-active --quiet "$readyUnit" || exit 0
cmp "$work/signed.efi" "$esp/EFI/Linux/$entry"
epoch=$(jq -er '.epoch' "$bundle")
log=$(journalctl -b -u "combined-unlock-$provider.service" -o cat --no-pager)
grep -Fxq "combined-unlock: success epoch=$epoch" <<<"$log" || exit 0
bootctl --esp-path="$esp" set-default "$entry"
rm -- "$work/promote-after-unlock"
