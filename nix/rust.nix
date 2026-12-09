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
          || relative == "interop/v2/wire-vectors.json"
          || relative == "interop/v2/parity-corpus.json";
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

  wasmRustcWrapper = pkgs.writeShellScriptBin "proxeny-wasm-rustc-wrapper" ''
    for arg in "$@"; do
      if [ "$arg" = "--crate-name" ]; then
        exec "$@" "--remap-path-prefix=$PWD=/proxeny"
      fi
    done
    exec "$@"
  '';

  wasmCommonArgs = {
    inherit src;
    strictDeps = true;
    pname = "proxeny-core-wasm";
    version = "0.1.0";
    CARGO_BUILD_TARGET = "wasm32-unknown-unknown";
    CARGO_PROFILE = "wasm-release";
    cargoExtraArgs = "--locked -p proxeny-core-wasm";
    doCheck = false;
    RUSTC_WRAPPER = "${wasmRustcWrapper}/bin/proxeny-wasm-rustc-wrapper";
    preBuild = ''
      vendor="''${cargoVendorDir:-}"
      if [ -z "$vendor" ] && [ -f .cargo/config.toml ]; then
        vendor=$(sed -n 's/^directory = "\([^"]*\)"/\1/p' .cargo/config.toml | head -n1)
      fi
      if [ -n "$vendor" ]; then
        export RUSTFLAGS="''${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$vendor=/cargo-vendor"
        for sub in "$vendor"/*/; do
          if [ -d "$sub" ]; then
            export RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=''${sub%/}=/cargo-vendor"
          fi
        done
      fi
      sysroot=$(rustc --print sysroot)
      export RUSTFLAGS="''${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$sysroot=/rustc-sysroot"
    '';
  };

  wasmCargoArtifacts = craneLib.buildDepsOnly (
    wasmCommonArgs
    // {
      cargoCheckCommand = "true";
    }
  );

  proxeny-core-wasm = craneLib.buildPackage (
    wasmCommonArgs
    // {
      cargoArtifacts = wasmCargoArtifacts;
      nativeBuildInputs = [
        pkgs.wasm-bindgen-cli
        pkgs.binaryen
        pkgs.nodejs_24
      ];
      doInstallCargoArtifacts = false;
      installPhaseCommand = ''
        mkdir -p "$out"
        wasm-bindgen --target web --out-dir "$out" \
          target/wasm32-unknown-unknown/wasm-release/proxeny_core_wasm.wasm
        node -e '
          const fs = require("node:fs");
          const path = process.argv[1];
          const src = fs.readFileSync(path, "utf8");
          let finalizerCount = 0;
          const withGenFinalizers = src.replace(
            /new FinalizationRegistry\(ptr => wasm\.__wbg_([a-z0-9_]+)\(ptr, 1\)\)/g,
            (_, fnName) => {
              finalizerCount += 1;
              return "__wbg_make_gen_finalization(ptr => wasm.__wbg_" + fnName + "(ptr, 1))";
            },
          );
          if (finalizerCount !== 3) {
            throw new Error("Expected 3 wasm-bindgen FinalizationRegistry entries, found " + finalizerCount);
          }
          const target = "export { initSync, __wbg_init as default };";
          const parts = withGenFinalizers.split(target);
          if (parts.length !== 2) {
            throw new Error("Expected exact wasm-bindgen export trailer in " + path);
          }
          const genFinalizerHeader = [
            "let __wbg_gen = 0;",
            "function __wbg_make_gen_finalization(freeFn) {",
            "    if (typeof FinalizationRegistry === \x27undefined\x27) {",
            "        return { register: () => {}, unregister: () => {} };",
            "    }",
            "    const reg = new FinalizationRegistry(held => {",
            "        if (wasm && held.gen === __wbg_gen) {",
            "            freeFn(held.ptr);",
            "        }",
            "    });",
            "    return {",
            "        register(target, ptr, token) {",
            "            reg.register(target, { ptr, gen: __wbg_gen }, token);",
            "        },",
            "        unregister(token) {",
            "            reg.unregister(token);",
            "        },",
            "    };",
            "}",
            "",
          ].join("\n");
          const patched = genFinalizerHeader
            + parts[0]
            + "function forceInitSync(module) {\n"
            + "    __wbg_gen += 1;\n"
            + "    wasm = undefined;\n"
            + "    wasmInstance = undefined;\n"
            + "    wasmModule = undefined;\n"
            + "    __wbg_init_promise = undefined;\n"
            + "    cachedUint8ArrayMemory0 = null;\n"
            + "    return initSync(module);\n"
            + "}\n"
            + "function currentWasmMemory() {\n"
            + "    return wasm ? wasm.memory : null;\n"
            + "}\n"
            + "export { initSync, forceInitSync, currentWasmMemory, __wbg_init as default };"
            + parts[1];
          fs.writeFileSync(path, patched);
        ' "$out/proxeny_core_wasm.js"
        wasm-opt -Oz \
          --enable-bulk-memory \
          --enable-nontrapping-float-to-int \
          --enable-sign-ext \
          --enable-mutable-globals \
          --enable-reference-types \
          --enable-multivalue \
          -o "$out/proxeny_core_wasm_bg.wasm" \
          "$out/proxeny_core_wasm_bg.wasm"
        gzip_bytes=$(gzip -c -9 "$out/proxeny_core_wasm_bg.wasm" | wc -c | tr -d '[:space:]')
        if [ "$gzip_bytes" -gt 563200 ]; then
          echo "WASM gzip size $gzip_bytes exceeds 550 KiB cap (563200 bytes)" >&2
          exit 1
        fi
        expected_sha256=${lib.escapeShellArg (lib.strings.trim (builtins.readFile ./wasm-core.sha256))}
        actual_sha256=$(sha256sum "$out/proxeny_core_wasm_bg.wasm" | cut -d' ' -f1)
        if [ "$actual_sha256" != "$expected_sha256" ]; then
          echo "WASM SHA-256 mismatch: expected $expected_sha256, got $actual_sha256" >&2
          exit 1
        fi
      '';
    }
  );
in
{
  inherit
    pkgs
    toolchain
    craneLib
    proxeny-coordinator
    proxeny-core-wasm
    ;

  checks = {
    inherit proxeny-coordinator proxeny-core-wasm;
    fmt = craneLib.cargoFmt { inherit (commonArgs) src pname version; };
    clippy = craneLib.cargoClippy (
      commonArgs
      // {
        inherit cargoArtifacts;
        cargoClippyExtraArgs = "--workspace --all-targets -- --deny warnings";
      }
    );
    wasm-clippy = craneLib.cargoClippy (
      wasmCommonArgs
      // {
        cargoArtifacts = wasmCargoArtifacts;
        cargoClippyExtraArgs = "-p proxeny-core-wasm -- --deny warnings";
      }
    );
    wasm-purity = craneLib.mkCargoDerivation (
      wasmCommonArgs
      // {
        cargoArtifacts = wasmCargoArtifacts;
        pnameSuffix = "-purity";
        buildPhaseCargoCommand = ''
          wasm_tree=$(cargo tree --offline --locked -p proxeny-core-wasm --target wasm32-unknown-unknown -e normal,build)
          if echo "$wasm_tree" | grep -E '(^| )(getrandom|cc|ring|rayon|js-sys|web-sys|crossbeam(-utils|-epoch|-deque)?|tracing-subscriber) '; then
            echo "Forbidden runtime/RNG/thread crate found in proxeny-core-wasm dependency graph" >&2
            exit 1
          fi
          core_tree=$(cargo tree --offline --locked -p proxeny-core --no-default-features --target wasm32-unknown-unknown -e normal,build)
          if echo "$core_tree" | grep -E '(^| )(getrandom|cc|ring|rayon|js-sys|web-sys|crossbeam(-utils|-epoch|-deque)?|tracing-subscriber|wasm-bindgen) '; then
            echo "Forbidden runtime/RNG/thread/bindgen crate found in proxeny-core --no-default-features graph" >&2
            exit 1
          fi
          cargo check --offline --locked -p proxeny-core --no-default-features --target wasm32-unknown-unknown
        '';
        doInstallCargoArtifacts = false;
        installPhaseCommand = "touch $out";
      }
    );
    core-no-default-features = craneLib.cargoTest (
      commonArgs
      // {
        inherit cargoArtifacts;
        pnameSuffix = "-core-no-default-features";
        cargoTestExtraArgs = "-p proxeny-core --no-default-features";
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
