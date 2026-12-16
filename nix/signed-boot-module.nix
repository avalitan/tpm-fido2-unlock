{ config, lib, pkgs, ... }:
let
  cfg = config.boot.tpmFido2SignedBoot;
  esp = config.boot.loader.efi.efiSysMountPoint;
  tools = import ./signed-boot-tools.nix { inherit pkgs; };
  settings = pkgs.writeText "guarded-boot-settings.json" (builtins.toJSON {
    inherit esp;
    inherit (cfg) bundle dbCertificate dbKey entryPrefix espDevice provider readyUnit stateDir;
    hostName = config.networking.hostName;
  });
  bootHook = pkgs.writeShellApplication {
    name = "${cfg.entryPrefix}-install-boot-generation";
    runtimeInputs = [ pkgs.coreutils pkgs.jq tools ];
    text = ''
      system=$(realpath "$1")
      if [[ "$system" != /nix/store/* || ! -x "$system/init" ]]; then
        echo 'Expected a NixOS system closure.' >&2
        exit 1
      fi
      name=''${system##*/}
      entry=${lib.escapeShellArg cfg.entryPrefix}-guarded-''${name%%-*}
      umask 077
      scratch=$(mktemp -d)
      trap 'rm -rf -- "$scratch"' EXIT
      # Read the generation's BootSpec at runtime to avoid a closure cycle.
      spec="$system/boot.json"
      kernel=$(jq -er '."org.nixos.bootspec.v1".kernel' "$spec")
      initrd=$(jq -er '."org.nixos.bootspec.v1".initrd' "$spec")
      params=$(jq -er '."org.nixos.bootspec.v1".kernelParams | join(" ")' "$spec")
      ${pkgs.buildPackages.systemdUkify}/lib/systemd/ukify build \
        --linux="$kernel" --initrd="$initrd" --cmdline="init=$system/init $params" \
        --stub=${config.systemd.package}/lib/systemd/boot/efi/linuxx64.efi.stub \
        --uname=${lib.escapeShellArg config.boot.kernelPackages.kernel.modDirVersion} \
        --os-release="@$system/etc/os-release" --efi-arch=x64 --output="$scratch/unsigned.efi"
      stage-guarded-uki ${settings} "$entry" "$system" "$scratch/unsigned.efi" promote
    '';
  };
  absolute = lib.types.strMatching "/[^\n\r]*";
in
{
  options.boot.tpmFido2SignedBoot = {
    enable = lib.mkEnableOption "signed guarded UKI staging and promotion after combined unlock";
    entryPrefix = lib.mkOption {
      type = lib.types.strMatching "[a-z0-9][a-z0-9-]*";
      default = config.networking.hostName;
      description = "Prefix used by reviewed baseline images, guarded entries and the update lock.";
    };
    espDevice = lib.mkOption {
      type = absolute;
      default = config.fileSystems.${esp}.device;
      description = "Device expected at the configured EFI mountpoint.";
    };
    stateDir = lib.mkOption {
      type = absolute;
      default = "/var/lib/tpm-fido2-unlock";
      description = "Private runtime directory with reviewed images, the approval authority and signed updates.";
    };
    bundle = lib.mkOption {
      type = absolute;
      description = "Writable host path of the enrolled, guarded UKI bundle on the EFI partition.";
    };
    dbKey = lib.mkOption {
      type = absolute;
      default = "/var/lib/sbctl/keys/db/db.key";
      description = "Runtime path of the Secure Boot db signing key.";
    };
    dbCertificate = lib.mkOption {
      type = absolute;
      default = "/var/lib/sbctl/keys/db/db.pem";
      description = "Runtime path of the Secure Boot db signing certificate.";
    };
    provider = lib.mkOption {
      type = lib.types.strMatching "[A-Za-z0-9_-]+";
      description = "Combined unlock provider whose successful unlock permits promotion.";
    };
    readyUnit = lib.mkOption {
      type = lib.types.singleLineStr;
      default = "display-manager.service";
      description = "Unit that must be active before promoting the new boot entry.";
    };
    settingsFile = lib.mkOption {
      type = lib.types.package;
      readOnly = true;
      default = settings;
      description = "Generated public settings for the signed boot tools.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.isx86_64;
        message = "Signed UKI staging uses the x86-64 systemd EFI stub and loader.";
      }
      {
        assertion = (config.boot.initrd.combinedUnlock.enable or false)
          && config.boot.initrd.combinedUnlock.phasePCR == 15
          && builtins.hasAttr cfg.provider config.boot.initrd.combinedUnlock.providers;
        message = "Signed UKI staging needs an enabled combined unlock provider and PCR15 phase closure.";
      }
    ];

    boot.loader = {
      systemd-boot.enable = lib.mkForce false;
      external = {
        enable = true;
        installHook = lib.getExe bootHook;
      };
    };

    systemd.services."${cfg.entryPrefix}-promote-guarded-boot" = {
      description = "Make a successfully unlocked guarded generation the default";
      wantedBy = [ "graphical.target" ];
      after = [ cfg.readyUnit ];
      unitConfig.RequiresMountsFor = esp;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${tools}/bin/promote-guarded-uki ${settings}";
      };
    };
  };
}
