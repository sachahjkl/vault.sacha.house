# vault.sacha.house

Read a KeePass database in a browser. Sign in with a site password or passkey, then unlock the copy locally.

Run `nix build` for the Go binary with embedded assets. Run `nix flake check` for the server and headless browser tests.
The tests use a synthetic KDBX and a virtual authenticator.

NixOS supplies the password-hash credential and publishes the encrypted snapshot. See [the design](docs/md/vault.md).
