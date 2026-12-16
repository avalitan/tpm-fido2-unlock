{ rustPlatform, pkg-config, libfido2, openssl, tpm2-tss, vmTest ? false }:

rustPlatform.buildRustPackage {
  pname = "tpm-fido2-unlock-native";
  version = "0.1.0";

  src = ../native;
  cargoLock.lockFile = ../native/Cargo.lock;
  nativeBuildInputs = [ pkg-config ];
  # Early boot uses the authenticator's HID connection.
  buildInputs = [ (libfido2.override { withPcsclite = false; }) openssl tpm2-tss ];
  buildFeatures = if vmTest then [ "vm-test" ] else [ ];

  postInstall = ''
    mv "$out/bin/tpm-fido2-unlock-native" "$out/bin/combined-unlock"
  '';
}
