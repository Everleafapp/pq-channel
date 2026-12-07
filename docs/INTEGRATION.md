# Using pq-channel in an app

## Card details (server never stores plain text)

1. On the phone, once: `generateKeyPair()`. Keep `secretKey` in the platform keystore. Send `armor("everleaf-pk", publicKey)`
   to the server, over the signed-in session.
2. On the server, when the card issuer returns the card: `sealCardDetails(devicePk, card, { cardId })`, store the box,
   drop the plain text from memory. Log nothing from the issuer response.
3. On the phone, on "Show card details": fetch the box and `openCardDetails(secretKey, box, { cardId })`.

The server still sees the issuer's answer for a moment in memory. The protection is that it is never written down
in plain text and never sent anywhere but the user's device key. A server that is fully taken over while a card is
being issued can still read it; this design does not claim otherwise.

## Device pairing

Desktop: `createOffer(label)` → show `armor("everleaf-pair", bytes)` as a QR code (or post it to your relay under
`code`). Phone: `answerOffer(offerBytes, deviceKeyPair, { label, expectCode? })` → send `answer` back. Desktop:
`acceptAnswer(pending, answer)`. Both show `sas`; continue only after the user confirms they match.

## Payment notes

Sender: `sealNote(recipientPk, { memo, invoice, amount, asset }, { binding: "<chain>:<reference>", signWith? })`.
Receiver: `openNote(secretKey, box, { binding, from? })`.

## Browser and Node

Pure TypeScript, no native code. Needs `globalThis.crypto.getRandomValues` (all modern browsers, Node 20+).
