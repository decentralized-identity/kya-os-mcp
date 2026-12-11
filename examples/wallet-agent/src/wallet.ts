/**
 * The wallet this example has a person asked at: kya.id.
 *
 * A wallet is known by the DID that signs its word for each grant. kya.id keeps the log of its DID
 * with a registry, so the DID names the registry's host and not its own. Check it at kya.id itself,
 * which gives the same DID as `listSigner`:
 *
 *     curl -s https://kya.id/api/health
 *
 * It is written here and nowhere else. To use another wallet, put its DID in its place.
 */
export const WALLET = 'did:webvh:QmZUejqUWFsZX3aTjFWrZneupXKCYcecr2pNSqpdGJFcZa:knowthat.ai:e:8DopZ3E8EoBS1gYGb67gS9';
