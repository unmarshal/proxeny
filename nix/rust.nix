# Rust toolchain + crane build graph for one system.
{ inputs, system }:
let
  pkgs = import inputs.nixpkgs {
    inherit system;
    overlays = [
      inputs.rust-overlay.overlays.default
      # JDK 8's JIT can SIGBUS on aarch64 macOS while running TLC.
      (final: prev: { tlaplus = prev.tlaplus.override { jre8 = final.jdk21_headless; }; })
    ];
  };
  inherit (pkgs) lib;

  # rustup and Nix read the same pinned toolchain.
  toolchainFor = p: p.rust-bin.fromRustupToolchainFile ../rust-toolchain.toml;
  toolchain = toolchainFor pkgs;
  craneLib = (inputs.crane.mkLib pkgs).overrideToolchain toolchainFor;

  # Cargo's normal filter omits the fixtures and SQL embedded with include_str!.
  src = lib.cleanSourceWith {
    src = ../.;
    filter =
      path: type:
      let
        relative = lib.removePrefix (toString ../. + "/") path;
        fixture =
          lib.hasPrefix "crates/proxeny-core/fixtures/" relative
          || lib.hasPrefix "crates/proxeny-coordinator/tests/fixtures/" relative
          || relative == "crates/proxeny-coordinator/src/v2/service/tests/proofs.json"
          || relative == "interop/v2/vectors.json"
          || relative == "interop/v2/wire-vectors.json";
        schema =
          lib.hasPrefix "crates/proxeny-coordinator/src/storage/" relative
          || lib.hasPrefix "crates/proxeny-coordinator/src/v2/storage/" relative;
        spec = builtins.elem relative [
          "specs/BoardComments.tla"
          "specs/BoardEdits.tla"
          "specs/Enrollment.tla"
          "specs/Personas.tla"
          "specs/TraceBoardComments.cfg"
          "specs/TraceBoardComments.tla"
          "specs/TraceBoardEdits.cfg"
          "specs/TraceBoardEdits.tla"
          "specs/TraceEnrollment.cfg"
          "specs/TraceEnrollment.tla"
          "specs/TracePersonas.cfg"
          "specs/TracePersonas.tla"
        ];
      in
      (craneLib.filterCargoSources path type)
      || (fixture && lib.hasSuffix ".json" relative)
      || (schema && lib.hasSuffix ".sql" relative)
      || spec;
    name = "proxeny-source";
  };

  commonArgs = {
    inherit src;
    strictDeps = true;
    pname = "proxeny-coordinator";
    version = "0.1.0";
  };

  cargoArtifacts = craneLib.buildDepsOnly commonArgs;

  # Tests run separately in checks.test.
  proxeny-coordinator = craneLib.buildPackage (
    commonArgs
    // {
      inherit cargoArtifacts;
      cargoExtraArgs = "--locked -p proxeny-coordinator";
      doCheck = false;
      meta.mainProgram = "proxeny-coordinator";
    }
  );
in
{
  inherit
    pkgs
    toolchain
    craneLib
    proxeny-coordinator
    ;

  checks = {
    inherit proxeny-coordinator;
    fmt = craneLib.cargoFmt { inherit (commonArgs) src pname version; };
    clippy = craneLib.cargoClippy (
      commonArgs
      // {
        inherit cargoArtifacts;
        cargoClippyExtraArgs = "--workspace --all-targets -- --deny warnings";
      }
    );
    test = craneLib.cargoTest (
      commonArgs
      // {
        inherit cargoArtifacts;
        nativeBuildInputs = [ pkgs.tlaplus ];
        # TLC opens a loopback RMI listener when running real trace validation in cargo test.
        __darwinAllowLocalNetworking = true;
        cargoTestExtraArgs = "--workspace --no-fail-fast";
      }
    );
  };
}
