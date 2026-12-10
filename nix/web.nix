{
  pkgs,
  proxeny-coordinator,
  proxeny-core-wasm,
}:
let
  inherit (pkgs) lib;

  # Locked nixpkgs installs the CLI module but does not expose bin/rolldown.
  rolldown = pkgs.writeShellScriptBin "rolldown" ''
    exec ${pkgs.nodejs_24}/bin/node ${pkgs.rolldown}/lib/node_modules/rolldown/bin/cli.mjs "$@"
  '';

  zkArtifacts = pkgs.linkFarm "proxeny-zk-artifacts" (
    lib.mapAttrsToList
      (name: sha256: {
        inherit name;
        path = pkgs.fetchurl {
          url = "https://snark-artifacts.pse.dev/semaphore/4.13.0/${name}";
          inherit sha256;
        };
      })
      {
        "semaphore-16.wasm" = "06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c";
        "semaphore-16.zkey" = "948763c7315a337b7722c0344a28af4be66fbbc618474d6dbe9036e799d1a3b5";
      }
  );

  npmRoot = lib.cleanSourceWith {
    src = ../.;
    name = "proxeny-npm-root";
    filter =
      path: _type:
      let
        relative = lib.removePrefix (toString ../. + "/") path;
      in
      builtins.elem relative [
        "package.json"
        "package-lock.json"
      ];
  };

  nodeModules = pkgs.importNpmLock.buildNodeModules {
    inherit npmRoot;
    nodejs = pkgs.nodejs_24;
    derivationArgs = {
      # The nixpkgs hook also calls npm rebuild after installing dependencies.
      npmFlags = [ "--ignore-scripts" ];
      npm_config_ignore_scripts = "true";
    };
  };

  webSrc = lib.cleanSourceWith {
    src = ../.;
    name = "proxeny-web-source";
    filter =
      path: type:
      let
        relative = lib.removePrefix (toString ../. + "/") path;
        within = directory: relative == directory || lib.hasPrefix "${directory}/" relative;
      in
      (
        builtins.elem relative [
          "package.json"
          "package-lock.json"
          "nix"
          "nix/wasm-core.sha256"
        ]
        || builtins.any within [
          "interop"
          "sdk"
          "pwa"
          "stewards"
          "scripts"
          "tests"
        ]
      )
      && !(builtins.any within [
        "pwa/dist"
        "pwa/artifacts"
        "stewards/dist"
      ])
      && !(lib.hasPrefix "tests/.e2e-" relative);
  };

  webInputs = {
    nativeBuildInputs = [
      pkgs.nodejs_24
      rolldown
    ];
    PROXENY_WASM_PKG_DIR = proxeny-core-wasm;
    PROXENY_EXPECTED_WASM_SHA256 = lib.trim (builtins.readFile ./wasm-core.sha256);
    PROXENY_ZK_ARTIFACTS = zkArtifacts;
    ROLLDOWN_BIN = lib.getExe rolldown;
    strictDeps = true;
  };
  prepareWeb = ''
    cp -r ${webSrc} source
    chmod u+w source
    cd source
    ln -s ${nodeModules}/node_modules node_modules
  '';

  mkPwa =
    {
      theme ? null,
      communityJson ? null,
      name ? "proxeny-pwa",
    }:
    pkgs.runCommand name
      (
        webInputs
        // lib.optionalAttrs (theme != null) { PROXENY_THEME_DIR = theme; }
        // lib.optionalAttrs (communityJson != null) { PROXENY_COMMUNITY_JSON = communityJson; }
      )
      ''
        ${prepareWeb}
        node --input-type=module -e '
          import { build } from "./scripts/build.mjs";
          await build({ pwaDir: process.env.out });
        '
      '';

  pwa = mkPwa { };

  proxeny-stewards =
    pkgs.runCommand "proxeny-stewards"
      (
        webInputs
        // {
          meta.mainProgram = "proxeny-stewards";
        }
      )
      ''
        ${prepareWeb}
        app="$out/share/proxeny-stewards"
        mkdir -p "$app/stewards" "$out/bin"
        cp package.json "$app/package.json"
        cp -r sdk "$app/sdk"
        cp -r stewards/* "$app/stewards/"
        ln -s ${nodeModules}/node_modules "$app/node_modules"
        cat > "$out/bin/proxeny-stewards" <<EOF
        #!${pkgs.runtimeShell}
        exec ${pkgs.nodejs_24}/bin/node "$app/stewards/server.mjs" "\$@"
        EOF
        chmod +x "$out/bin/proxeny-stewards"
      '';
in
{
  inherit
    zkArtifacts
    nodeModules
    rolldown
    mkPwa
    pwa
    proxeny-stewards
    ;

  checks = {
    inherit pwa proxeny-stewards;
    v2-interop = pkgs.runCommand "proxeny-v2-interop" webInputs ''
      ${prepareWeb}
      node interop/v2/check.mjs
      touch "$out"
    '';
    v2-wasm-core =
      pkgs.runCommand "proxeny-v2-wasm-core"
        (
          webInputs
          // {
            PROXENY_REPLAY_FIXTURE = ../crates/proxeny-coordinator/src/v2/service/tests/proofs.json;
          }
        )
        ''
          ${prepareWeb}
          timeout --kill-after=10 600 node --test --test-timeout=120000 tests/v2/wasm_core.mjs
          timeout --kill-after=10 600 node --test --test-timeout=120000 tests/v2/wasm_parity.mjs
          timeout --kill-after=10 600 node --test --test-timeout=120000 tests/v2/wasm_scale.mjs
          touch "$out"
        '';
    v2-sdk-unit =
      pkgs.runCommand "proxeny-v2-sdk-unit"
        (
          webInputs
          // {
            # tests/v2/sw.mjs binds a loopback listener via pwa/serve.mjs.
            __darwinAllowLocalNetworking = true;
            # Linux Nix sandboxes lack a Chromium binary; local/CI runs require Chromium.
            PROXENY_ALLOW_SKIP_BROWSER = "1";
          }
        )
        ''
          ${prepareWeb}
          export PROXENY_REPLAY_FIXTURE=${../crates/proxeny-coordinator/src/v2/service/tests/proofs.json}
          PROXENY_SKIP_LOCAL_CIRCUITS=1 timeout --kill-after=10 300 node tests/v2_sdk_unit.test.mjs
          touch "$out"
        '';
    v2-serve-bootstrap =
      pkgs.runCommand "proxeny-v2-serve-bootstrap"
        (
          webInputs
          // {
            PROXENY_COORDINATOR_BIN = "${proxeny-coordinator}/bin/proxeny-coordinator";
            # serve-v2 binds a loopback listener on 127.0.0.1:0.
            __darwinAllowLocalNetworking = true;
          }
        )
        ''
          ${prepareWeb}
          timeout --kill-after=10 300 node tests/v2_serve_bootstrap.test.mjs
          touch "$out"
        '';
    v2-serve-browser =
      pkgs.runCommand "proxeny-v2-serve-browser"
        (
          webInputs
          // {
            PROXENY_COORDINATOR_BIN = "${proxeny-coordinator}/bin/proxeny-coordinator";
            PROXENY_REPLAY_FIXTURE = ../crates/proxeny-coordinator/src/v2/service/tests/proofs.json;
            __darwinAllowLocalNetworking = true;
            PROXENY_ALLOW_SKIP_BROWSER = "1";
          }
        )
        ''
          ${prepareWeb}
          timeout --kill-after=10 300 node tests/v2_serve_browser.test.mjs
          touch "$out"
        '';
    stewards-test =
      pkgs.runCommand "proxeny-stewards-test"
        (
          webInputs
          // {
            # Steward startup tests bind loopback listeners.
            __darwinAllowLocalNetworking = true;
          }
        )
        ''
          ${prepareWeb}
          node tests/stewards.test.mjs
          touch "$out"
        '';
    e2e =
      pkgs.runCommand "proxeny-e2e"
        (
          webInputs
          // {
            PROXENY_COORDINATOR_BIN = "${proxeny-coordinator}/bin/proxeny-coordinator";
            # Darwin sandboxes require an explicit opt-in for loopback listeners.
            __darwinAllowLocalNetworking = true;
          }
        )
        ''
          ${prepareWeb}
          node tests/e2e.mjs
          touch "$out"
        '';
    three-service-spec =
      pkgs.runCommand "proxeny-three-service-spec"
        {
          nativeBuildInputs = [ pkgs.tlaplus ];
          strictDeps = true;
          # Even single-worker TLC creates an RMI listener for its fingerprint set.
          __darwinAllowLocalNetworking = true;
        }
        ''
          mkdir specs
          cp ${../specs/ThreeService.tla} specs/ThreeService.tla
          cp ${../specs/ThreeService.cfg} specs/ThreeService.cfg
          tlc -workers 1 -metadir "$TMPDIR/tlc" specs/ThreeService.tla
          touch "$out"
        '';
    personas-spec =
      pkgs.runCommand "proxeny-personas-spec"
        {
          nativeBuildInputs = [ pkgs.tlaplus ];
          strictDeps = true;
          __darwinAllowLocalNetworking = true;
        }
        ''
          mkdir specs
          cp ${../specs/Personas.tla} specs/Personas.tla
          cp ${../specs/Personas.cfg} specs/Personas.cfg
          tlc -workers 1 -metadir "$TMPDIR/tlc" specs/Personas.tla
          touch "$out"
        '';
    board-edits-spec =
      pkgs.runCommand "proxeny-board-edits-spec"
        {
          nativeBuildInputs = [ pkgs.tlaplus ];
          strictDeps = true;
          __darwinAllowLocalNetworking = true;
        }
        ''
          mkdir specs
          cp ${../specs/BoardEdits.tla} specs/BoardEdits.tla
          cp ${../specs/BoardEdits.cfg} specs/BoardEdits.cfg
          tlc -workers 1 -metadir "$TMPDIR/tlc" specs/BoardEdits.tla
          touch "$out"
        '';
    board-comments-spec =
      pkgs.runCommand "proxeny-board-comments-spec"
        {
          nativeBuildInputs = [ pkgs.tlaplus ];
          strictDeps = true;
          __darwinAllowLocalNetworking = true;
        }
        ''
          mkdir specs
          cp ${../specs/BoardComments.tla} specs/BoardComments.tla
          cp ${../specs/BoardComments.cfg} specs/BoardComments.cfg
          tlc -workers 1 -metadir "$TMPDIR/tlc" specs/BoardComments.tla
          touch "$out"
        '';
    admin-roles-spec =
      pkgs.runCommand "proxeny-admin-roles-spec"
        {
          nativeBuildInputs = [ pkgs.tlaplus ];
          strictDeps = true;
          __darwinAllowLocalNetworking = true;
        }
        ''
          mkdir specs
          cp ${../specs/AdminRoles.tla} specs/AdminRoles.tla
          cp ${../specs/AdminRoles.cfg} specs/AdminRoles.cfg
          tlc -workers 1 -metadir "$TMPDIR/tlc" specs/AdminRoles.tla
          touch "$out"
        '';
    moderation-roles-spec =
      pkgs.runCommand "proxeny-moderation-roles-spec"
        {
          nativeBuildInputs = [ pkgs.tlaplus ];
          strictDeps = true;
          __darwinAllowLocalNetworking = true;
        }
        ''
          mkdir specs
          cp ${../specs/ModerationRoles.tla} specs/ModerationRoles.tla
          cp ${../specs/ModerationRoles.cfg} specs/ModerationRoles.cfg
          tlc -workers 1 -metadir "$TMPDIR/tlc" specs/ModerationRoles.tla
          touch "$out"
        '';
  };
}
