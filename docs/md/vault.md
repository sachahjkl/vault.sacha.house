# Emergency vault access

The public hostname must work without the tailnet. Authenticate one owner with a dedicated password or a user-verified passkey.
SOPS owns the Argon2id site password hash in `secrets/homelab.yaml` under `vault-reader/password-hash`.
systemd supplies a read-only credential. A rotation restarts the reader and discards pending challenges.
The reader only writes passkey records to `/data/VaultAuth`. Password rotation does not revoke passkeys.
There is no public signup or password reset.
Enrollment requires a fresh password check. Bind WebAuthn to the exact vault origin, separate from the main site.
Return the encrypted snapshot in the successful login response. Do not issue a reusable cookie or download link.
Keep one-use challenges in memory for two minutes and limit password verification work.

A local publisher replaces a single encrypted snapshot in volatile storage on each file change.
The web process cannot browse the source directory. There is no upload or merge operation.
The owner needs the original master password even after site authentication.

Run the reader in a dedicated browser worker. Keep the master password and decrypted entries off the server.
Send only search results and the selected entry to the view. Destroy the worker on lock and page exit.
No browser database, service worker, analytics or remote assets. An untrusted client or compromised origin can still capture unlocked data.

Use the visual conventions of the house admin pages so the owner recognizes the login on an unfamiliar device.
Keep site login and local unlock on separate screens. Put passkey enrollment outside the sign-in form.
Serve Fira Code from this origin. Display the results and selected entry side by side when space permits.
On narrow screens, preserve the search and scroll position when the owner returns to the list.
Give the list the entire workspace until the owner selects an entry. Use the list width to choose
between columns and stacked rows. Keep forms narrow enough to read. Follow the system theme by default.
Keep manual theme changes in the current tab across locks without storing data on a borrowed device.
Use a constant warning at the start of the tab title. A capture picker can truncate it.
The screen capture policy restricts requests from this page. It cannot stop capture by other software.
Use the KeePass group hierarchy for navigation. Names can repeat or contain slashes, so never parse a display path.
Count all entries in each subtree. Apply search terms inside the selected subtree.
Use the same folding rules for filtering and highlighting. Map matches back to whole graphemes in the original text.
Compute highlights only for the current page in the worker. Show a matching tag, group or public hostname
when the title and username do not explain a match. Keep URL paths, parameters and protected URLs out of the list.

Keep owner as the WebAuthn user handle. Existing records contain a COSE key and signature counter.
For records without backup eligibility, learn the flag from the first verified assertion and persist it.
Reject later changes to that flag.
