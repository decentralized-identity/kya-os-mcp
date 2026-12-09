/**
 * The refusal of JSON a peer signed or sent that holds, at any depth, a member named `__proto__`
 * (`holdsProtoMember`). `JSON.parse` keeps such a member as an object's own, and a copy made by
 * assignment, as a schema makes one, drops it without a word, so what is read would be less than
 * what was sent. A reader refuses it instead, in words of its own that quote nothing of the peer's.
 */

/** Why such JSON is refused, as every reader that refuses it says. */
export const PROTO_MEMBER_REFUSAL = 'A member is named "__proto__", which a copy drops without a word';

/** Thrown by a reader that refuses such JSON. Its message is {@link PROTO_MEMBER_REFUSAL}. */
export class ProtoMemberError extends SyntaxError {
  constructor() {
    super(PROTO_MEMBER_REFUSAL);
    this.name = 'ProtoMemberError';
  }
}
