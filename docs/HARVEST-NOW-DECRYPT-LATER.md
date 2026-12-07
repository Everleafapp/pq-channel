# Harvest now, decrypt later

Encryption has a problem that signatures don't: **the attack can start before the quantum computer exists.**

A signature only has to hold until the transaction it signs is final. If a quantum computer arrives in 2035, a
2026 signature is long settled. Encrypted data is different. Anyone who records the ciphertext today (a network
tap, a leaked database, a backup on a lost laptop) can store it and open it once a large quantum computer can run
Shor's algorithm against the key exchange. X25519, ECDH and RSA key exchange would all fall to that.

What that means for wallet data:

- **Card numbers and CVVs** stay valid for years. A card detail sent today under X25519 alone could be read later.
- **Device pairing** traffic carries session keys and, in many apps, wallet metadata.
- **Payment notes** (who paid whom, for what) are private for as long as the people in them are alive.

The fix is to add a post-quantum key exchange now, in the places where data must stay secret for years. NIST
published ML-KEM (FIPS 203) in August 2024 for exactly this. Browsers and messaging apps already ship hybrid
X25519 + ML-KEM key exchange, so the classical part still protects you if ML-KEM turns out weaker than thought.

pq-channel applies the same hybrid idea to our own data flows. It is not a claim that any system is
"quantum-proof": it uses ML-KEM-768, which is believed to resist known quantum attacks, together with X25519.

Nobody knows when, or whether, a quantum computer large enough to break X25519 will be built. The point of acting
now is that the data you send today is the data that would be harvested.
