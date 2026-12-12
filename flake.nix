{
  description = "Proxeny — operator-blind referral network and open protocol";

  # One nixpkgs for the toolchain, build graph and development tools.
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    inputs@{ nixpkgs, ... }:
    let
      systems = [
        "aarch64-linux"
        "aarch64-darwin"
        "x86_64-linux"
      ];
      perSystem = nixpkgs.lib.genAttrs systems (
        system:
        let
          rust = import ./nix/rust.nix { inherit inputs system; };
          web = import ./nix/web.nix {
            inherit (rust)
              pkgs
              proxeny-coordinator
              proxeny-core-wasm
              expectedWasmSha256
              ;
          };
        in
        rust // web // { checks = rust.checks // web.checks; }
      );
      forAll = f: nixpkgs.lib.genAttrs systems (system: f system perSystem.${system});
    in
    {
      packages = forAll (
        _: p: {
          inherit (p)
            proxeny-coordinator
            proxeny-core-wasm
            pwa
            ;
          default = p.proxeny-coordinator;
        }
      );

      lib = forAll (_: p: { inherit (p) mkPwa; });

      checks = forAll (_: p: p.checks);

      devShells = forAll (_: p: { default = import ./nix/devshell.nix p; });

      formatter = forAll (
        _: p:
        p.pkgs.writeShellApplication {
          name = "proxeny-nix-fmt";
          text = ''
            shopt -s globstar
            exec ${p.pkgs.nixfmt}/bin/nixfmt "$@" flake.nix nix/**/*.nix
          '';
        }
      );
    };
}
