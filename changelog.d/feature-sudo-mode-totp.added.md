- Confirm TYPO3's Sudo Mode dialog with the code of an authenticator app: a user
  who has set up TOTP gets a code field above the password field. A user who
  signs in through an identity provider (for example with OAuth) often has no
  password they know, and could not open the MFA settings or register a first
  passkey. The TOTP provider of the core checks the code and locks itself after
  three wrong codes in a row, as at the login. Needs TYPO3 12.4.32, 13.4.13,
  14.3.0 or later, like the confirmation with a passkey.
