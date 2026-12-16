# Test data

`vectors.json` holds the shared test vectors every purple SDK passes: a device fingerprint, an Ed25519-signed reply
(with a tampered copy and a wrong key), and the license inside it. Each SDK's offline tests read it.

`large.json` holds a signed reply with a large sealed `protected` block, signed by its own test key. The C tests use it to
check that `license_json` stays whole JSON when the reply is bigger than its buffer.

The `features` vector holds a signed reply whose license unlocks two features, signed by its own test key, with codes it
has and codes it doesn't (matching is exact, so a different case doesn't count).

The `usage` vector holds a signed reply for a usage-based key (100 units a month, 40 used), signed by its own test key.
SDKs read the counts from it offline.

The `vm` vector lists what computers report about themselves (vendor, model and whether the processor says it runs
under a hypervisor) with the virtual machine name every SDK has to give for each, or an empty string for a physical
computer.

The `nonce` vector holds a signed reply to a feature check (checkFeature). It carries the `nonce` the app sent, so SDKs
can test that a reply with the right nonce counts and one with any other nonce, or none, doesn't. Signed by its own test
key, checked at 2026-12-04, with the same two features as the `features` vector.

## Live tests

Each SDK also has live tests that activate, check and deactivate real keys. They run when `PURPLE_FIXTURE` names a JSON
file describing a test workspace (for Node, `node/test/.fixture.json`):

```json
{
  "api": "https://api.usepurple.dev",
  "productId": "prod_...",
  "otherProductId": "prod_...",
  "publicKey": "the workspace's public signing key",
  "keys": ["three fresh keys on a tier that allows 2 devices and 14 days offline"],
  "otherKey": "a key for the other product",
  "tierId": "tier_...",
  "licenseIds": ["the three keys' license IDs"]
}
```

The Node tests also suspend and restore a key through the dashboard, so their fixture adds `app` (the dashboard address),
`cookie` and `headers` for a signed-in session.

The product should have a free trial turned on and a published 2.0.0 release with a linux/x64 file. Use test mode keys,
and fresh keys for each run.
