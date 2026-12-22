- Passkey list: "Rename", "Remove" and Enter in the name field no longer submit
  the form of the page around the list, Escape discards a new name instead of
  saving it, and the dialog that confirms a removal shows special characters in
  the name correctly. The buttons name their passkey for screen readers, the
  outcome of each change is announced, the focus stays in the list, and the
  table scrolls inside its frame on narrow screens.
- Registering a passkey on TYPO3 12.4 no longer fails with an error 503 when
  version 6.4 of `symfony/uid` is installed.
