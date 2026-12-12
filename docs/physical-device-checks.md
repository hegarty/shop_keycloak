# Physical device checks

The post-deploy suite uses a Chrome virtual authenticator. These checks cover what it
can't:

- platform authenticators (Face ID, Touch ID, Windows Hello, Android biometrics);
- synced passkeys (iCloud Keychain, Google Password Manager);
- cross-device (hybrid/QR) sign-in;
- the real invitation email.

Run them on **staging** after any change to WebAuthn policy, flows, theme or Keycloak
version, and before the first production invitation. Record one row per device and
browser. Use a dedicated test account (`device-check-<name>`), never the automated
fixture.

## Procedure

1. **Invite.** An admin invites the test account (docs/operations.md, "Invite a user").
2. **Enroll.** On the device, open the email link and create a passkey. Expect the
   biometric or PIN prompt, then the message "Passkey registered".
3. **Sign in.** Open `https://app.staging.devmoto.us/catalog` in a fresh private window.
   Expect a redirect to `auth.staging.devmoto.us`, then "Sign in with Passkey",
   biometric, and the catalog. `/auth/me` should show the expected subject and roles.
4. **Second passkey.** Signed in, open the account console
   (`https://auth.staging.devmoto.us/realms/devmoto/account`), go to *Account security
   → Signing in*, and set up a passkey on the *other* device (phone ↔ laptop). Sign out,
   then sign in with each.
5. **Cross-device.** On a laptop with no local passkey, sign in using the phone (QR,
   hybrid).
6. **Recovery.** An admin deletes both passkeys and re-invites (docs/operations.md,
   "Recovery"). Re-enroll, sign in, and confirm `/auth/me` shows the **same subject** as
   before.
7. **Logout.** Use *Sign out* in the app, then press Back or reopen the app. A new
   passkey prompt is required.
8. **Negative.** On the login page, there is no registration link and no
   username/password form.

## Record

| Date | Environment | Keycloak / config revision | Device + OS | Browser | Authenticator | Enroll | Sign-in | 2nd passkey | Cross-device | Recovery (same subject) | Logout | Tester | Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| _not yet run: no staging environment exists as of 2026-12-08_ | | | | | | | | | | | | | |

Minimum matrix before the first production invitation:

- iPhone with Safari, using an iCloud Keychain passkey.
- Android phone with Chrome, using a Google Password Manager passkey.
- macOS with Safari or Chrome, using Touch ID or an iCloud passkey.
- Windows laptop with Edge or Chrome, using Windows Hello.
- Any laptop signing in through a phone (hybrid).
- For administrators: a YubiKey in the master realm, checking that a non-allow-listed
  key is refused.
