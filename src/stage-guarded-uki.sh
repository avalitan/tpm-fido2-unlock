set -euo pipefail

if [[ $# != 5 ]]; then
  echo 'Usage: stage-guarded-uki SETTINGS ENTRY SYSTEM UKI manual|promote' >&2
  exit 2
fi
settings=$1
entry=$2
system=$(realpath "$3")
candidate=$4
mode=$5
prefix=$(jq -er '.entryPrefix' "$settings")
esp=$(jq -er '.esp' "$settings")
device=$(jq -er '.espDevice' "$settings")
hostname=$(jq -er '.hostName' "$settings")
state=$(jq -er '.stateDir' "$settings")
bundle=$(jq -er '.bundle' "$settings")
dbKey=$(jq -er '.dbKey' "$settings")
dbCertificate=$(jq -er '.dbCertificate' "$settings")

if [[ ! "$prefix" =~ ^[a-z0-9][a-z0-9-]*$ || ! "$entry" =~ ^${prefix}-guarded-[a-z0-9][a-z0-9-]*$ ]]; then
  echo 'Expected a guarded entry for the configured prefix.' >&2
  exit 2
fi
if [[ "$system" != /nix/store/* || ! -x "$system/init" || ! -f "$candidate" ||
      ("$mode" != manual && "$mode" != promote) ]]; then
  echo 'Expected a built system, UKI and activation mode.' >&2
  exit 1
fi
if [[ $EUID != 0 || $(< /proc/sys/kernel/hostname) != "$hostname" ]]; then
  echo 'Run as root on the configured host.' >&2
  exit 1
fi
mounted=$(findmnt -nro SOURCE --mountpoint "$esp")
mounted=$(realpath -e "$mounted")
device=$(realpath -e "$device")
if [[ "$mounted" != "$device" ]]; then
  echo 'The mounted EFI partition does not match the configured device.' >&2
  exit 1
fi

umask 077
exec 9>"/run/$prefix-uki-update.lock"
flock -n 9
work=$state/updates/$entry
uki=$esp/EFI/Linux/$entry.efi

preserves_approvals() {
  jq -e --slurpfile old "$1" '
    del(.approvals) == ($old[0] | del(.approvals)) and
    (.approvals as $new | all($old[0].approvals[]; . as $approval | $new | index($approval) != null))
  ' "$2" >/dev/null
}

if [[ -d "$work" ]]; then
  if [[ $(readlink -f "$work/system") != "$system" ]]; then
    echo "Entry $entry already refers to another generation." >&2
    exit 1
  fi
  preserves_approvals "$work/approved-bundle.json" "$bundle"
else
  if [[ -e "$uki" ]]; then
    echo "EFI image $uki already exists without its local verification files." >&2
    exit 1
  fi
  mkdir -p "$state/updates"
  staging=$(mktemp -d "$state/updates/.$entry.XXXXXXXX")
  trap 'rm -rf -- "$staging"' EXIT
  cp "$bundle" "$staging/original-bundle.json"
  cp "$staging/original-bundle.json" "$staging/approved-bundle.json"
  sbsign --key "$dbKey" --cert "$dbCertificate" --output "$staging/signed.efi" "$candidate"
  measure-guarded-uki --settings "$settings" --candidate "$staging/signed.efi" \
    --output "$staging/expected-pcrs.json" --system "$system"
  combined-unlock-manage approve --bundle "$staging/approved-bundle.json" \
    --authority "$state/authority.pem" --expected-pcrs "$staging/expected-pcrs.json"
  preserves_approvals "$staging/original-bundle.json" "$staging/approved-bundle.json"
  cmp "$bundle" "$staging/original-bundle.json"
  cp "$staging/approved-bundle.json" "$bundle.new"
  cmp "$staging/approved-bundle.json" "$bundle.new"
  sync -f "$esp"
  mv -T "$bundle.new" "$bundle"
  ln -s "$system" "$staging/system"
  mv -T "$staging" "$work"
fi

sbverify --cert "$dbCertificate" "$work/signed.efi"
gcroot=/nix/var/nix/gcroots/$entry
if [[ ! -L "$gcroot" ]]; then
  ln -s "$system" "$gcroot"
fi
[[ $(readlink -f "$gcroot") == "$system" ]]
if [[ ! -f "$uki" ]]; then
  cp "$work/signed.efi" "$uki.new"
  cmp "$work/signed.efi" "$uki.new"
  mv -T "$uki.new" "$uki"
fi
cmp "$work/signed.efi" "$uki"
if [[ "$mode" == promote ]]; then
  touch "$work/promote-after-unlock"
fi
sync -f "$esp"
bootctl --esp-path="$esp" set-oneshot "$entry.efi"
printf 'Ready for one-shot boot: %s.efi\n' "$entry"
