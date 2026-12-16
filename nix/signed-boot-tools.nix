{ pkgs }:
let
  python = pkgs.python3.withPackages (ps: [ ps.pefile ps.pyyaml ]);
  management = import ./management-package.nix { inherit pkgs; };

  measure = pkgs.writeShellApplication {
    name = "measure-guarded-uki";
    runtimeInputs = [ pkgs.sbsigntool pkgs.tpm2-tools pkgs.util-linux ];
    text = ''exec ${python}/bin/python3 ${../src/measure_guarded_uki.py} "$@"'';
  };

  stage = pkgs.writeShellApplication {
    name = "stage-guarded-uki";
    runtimeInputs = with pkgs; [
      coreutils diffutils jq util-linux systemd sbsigntool management measure
    ];
    text = builtins.readFile ../src/stage-guarded-uki.sh;
  };

  promote = pkgs.writeShellApplication {
    name = "promote-guarded-uki";
    runtimeInputs = with pkgs; [ coreutils diffutils gnugrep gnused jq util-linux systemd ];
    text = builtins.readFile ../src/promote-guarded-uki.sh;
  };
in
pkgs.symlinkJoin {
  name = "tpm-fido2-signed-boot-tools";
  paths = [ measure stage promote ];
  meta.mainProgram = "stage-guarded-uki";
}
