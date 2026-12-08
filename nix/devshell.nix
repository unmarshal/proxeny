# Pinned development tools; checks supply their build inputs through crane.
p:
p.craneLib.devShell {
  checks = p.checks;
  CARGO_BUILD_JOBS = "8";
  PROXENY_ZK_ARTIFACTS = "${p.zkArtifacts}";
  shellHook = ''
    export PATH="$(git rev-parse --show-toplevel 2>/dev/null || pwd)/target/debug:$PATH"
  '';
  packages = with p.pkgs; [
    rust-analyzer
    just
    jq
    nixfmt
    circom
    tlaplus
    jdk21_headless # specs/check.sh also records java -version directly.
    python3
    shellcheck
    nodejs_24
    p.rolldown
    wasm-bindgen-cli
    binaryen
    cargo-mutants
    git
    bash
  ];
}
